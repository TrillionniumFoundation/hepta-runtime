# Fixed Laya scorer3 split qualification

This independent research crate evaluates the final stored RowLoRA scorer layer for one already sealed 671-word edit. It uses the original cached input to that layer. It does not execute the 321M encoder, alter weights, select another candidate, fit a calibrator, or add an MCP tool.

## Why this narrow evaluator is needed

The original native Laya transaction verified exact storage edits and inverse restoration. Its candidate changed only `model.scorer.3.A[1,768]`. The frozen scalar `model.scorer.3.B[1,1]` is nonzero, and all scorer.1, base and upstream bytes were unchanged. Those byte proofs did not execute the deployed split arithmetic.

The actual source forward is:

```python
base(x).index_add(-1, row_index, F.linear(F.linear(x, A), B))
```

A materialized `base_weight + B @ A` is a different F32 computation. The synthetic cancellation control makes that distinction observable.

## Original fixed inputs

The full parent and candidate adapter identities, the 16 original feature chunk identities, the two F16 base tensor identities and the original source/context identities are closed constants in `src/profile.rs`. No private checkpoint, cache array, label, or derived packet is committed here.

Each original chunk has 32 rows. The complete cohort contains 512 rows, including the 343 historically amended test rows. Every row is consumed as the original `[1,7,768]` shape. This program does not select or inspect labels and does not turn those historical rows into a new blind test.

The previous full encoder extraction has an observed attempt interval of **512 to 544**, with its exact total unknown. This new suffix program does not rewrite that history.

`PACKET_FORMAT_V1.json` specifies the exact 22,072,137-byte carrier. It retains the complete original adapters and chunks. A byte-only exporter copies their original bytes, checks the complete original archive and each included member, and binds the base extraction receipt. It does not infer missing base output from cached parent logits.

The base tensors are the exact original F16 `scorer.3.weight[1,768]` and `scorer.3.bias[1]`. The external extraction receipt records a complete 643,835,514-byte base SHA check and extraction through the same stable descriptor. The native worker authenticates the tensor bytes and that receipt. It does not itself reread the complete base file or claim that a bare subset hash is a complete-file membership proof.

## Operator and finite precision

For each row the worker performs these separate stages:

1. F32 base linear product followed by F32 bias addition.
2. F32 inner product with the stored A factor.
3. F32 outer product with the stored B factor.
4. A separate F32 addition at row index zero.
5. The original squeeze and Boolean mask, with false slots exactly `-10000.0f32`.

F16 widening preserves finite normal values, subnormals and signed zeros and rejects NaN or infinity. The Rust reduction explicitly multiplies and then adds in F32; it uses neither a merged weight, F64 accumulation nor `mul_add`. Every stage is checked for finiteness before masking.

This source contract does not assert bitwise identity with a BLAS implementation. The independent Torch reference retains the three separate `F.linear` calls and `index_add`. Its actual version, CPU placement, thread counts and process/source identities must be recorded. The available proposed CPU reference has Torch 2.13.0+rocm10.0.0, while the original cache was generated with Torch 2.15.0+cpu. Numerical agreement is a remaining gate.

Both workers emit all five stages for parent and candidate, in a fixed 143,384-byte output. The independent standard-library checker compares all 35,840 stage scalars and the additional 7,168 parent-to-original-cache scalars. Intermediate discrepancies are diagnostic. The four predeclared final-logit gates each require maximum absolute error at most `1e-5` and identical first-index argmax choices on all 512 rows:

- native parent versus Torch parent;
- native candidate versus Torch candidate;
- native parent versus original cached parent;
- Torch parent versus original cached parent.

False masks must have the exact F32 `-10000` bits. True masks copy the corresponding unmasked value exactly. Ties choose the first of the seven masked logits; an all-false mask therefore chooses index zero.

A failed numerical gate is retained. The threshold, reduction, input or candidate cannot be changed and retried within the same execution plan.

## Source and execution boundaries

The CLI verifies its compiled source identity and the full executing ELF SHA before decoding the packet. It verifies the packet SHA and all original sections before decoding numerical inputs. Inputs require canonical absolute regular files with stable descriptor/path identity and one hard link. Outputs use create-new publication.

Successful work is exactly two cohort phases, parent once and candidate once. It is 1,024 row suffix calls, 3,072 row linear calls, and 11,017,216 declared scalar products per implementation. These are suffix operations, not zero model work. There are zero encoder forwards, gradient steps, label decodes and calibrator fits. No third restored forward is required: the historical inverse already reproduces the exact parent artifact bytes, and this worker is read-only.

The full packet, native binary, reference source/environment, checker and outer one-shot process limits require a final frozen execution binding. This repository's source build does not authorize actual inference.

The CLI is:

```text
hepta-laya-scorer3-split-research validate|run PACKET PACKET_SHA SOURCE_SHA EXECUTABLE_SHA NEW_OUTPUT
```

`validate` performs only admission and decoding. `run` produces the two phases for external comparison. The native receipt's `suffix_and_output_wall_seconds` covers suffix arithmetic and output publication; it excludes ELF/input authentication and decoding. The outer driver must separately record the complete child wall, CPU, RSS, exit and reap result. A successful worker exit means its output was produced; it does not itself mean numerical qualification or task-quality improvement.

## Source-only CI

The additive workflow checks the exact head and, for a pull request, its original prospective merge. Rust 1.95.0 runs locked offline format, all-target check, Clippy, sixteen synthetic Rust controls and a release build. Python sources are parsed without importing Torch or private data. The independent checker's separate pure controls are also source-only. The artifact manifest binds the complete source manifest, lock, compiler, Git commit/tree, commands, logs and ELF.

The original Runtime workflows and root Cargo files remain unchanged. No operator-host Cargo command is part of this procedure.

## Limits of the cached cut

The deepest cached cut is valid for this exact A3-only edit. A candidate that changes scorer.1, the encoder or any upstream state requires an earlier cut and a different evaluator. This qualifier cannot be used to validate an Adam_price or ACT change through the same frozen last-input cache.

Numerical parity alone does not establish better task quality, current live Pocket4 backend identity, trading profit or a globally optimal NDU law. Any subsequent use of historical labels or frozen calibration requires a separately explicit protocol and retains the original selection and test history.
