# Actual E6 F64 head147 native artifact transaction

The retained Runtime performed an actual exact F64 edit and inverse on a typed artifact derived bit for bit from the actual E6 parent and Direct candidate checkpoints. HIA machine code supplied the rejection decision. The final isolated active artifact equals the complete original parent artifact.

## Parameter identity and layout

The original pinned NumPy constructor loads both networks as F64. The selected footprint is the first three rows of `network.w2` (144 words, row-major) followed by the first three entries of `network.b2` (3 words). It has 147 coordinates, 87 changed words, and 60 exact no-ops. All numeric differences between the actual parent and Direct checkpoint are within this footprint. None of the 87 changed candidate values can be represented losslessly in F32.

The host serializes a new canonical safetensors research view with one F64 tensor named `head147`, shape [147]. This explicit view has 480 header bytes and 1,176 payload bytes, totaling 1,656 bytes. Its metadata binds both gzip checkpoint identities and the complete private coordinate manifest.

| Object | SHA256 |
| --- | --- |
| Original parent gzip checkpoint | da7e77018f55126fe75cb83b1013ac117b444314228438a1e1abde866b620e3d |
| Original Direct gzip checkpoint | 1b557abbd3826a8e280da9d60c33cc42a731413f8c9fb244335344a61b33f3c7 |
| Complete 147-coordinate manifest | 441e70db1e32889a1b8fa5c981ce7df2da15b032e1da80735b3272194239edb5 |
| Parent 1,176-byte parameter payload | a41aeb98bc068e0788bca39f4c2f2d2923d9fea97c43d5cd9d3e69498f724956 |
| Candidate parameter payload | 903487ecf10f0d2b1b02da32433ac1a26cedc9b36a2cb75f04c72912549fec56 |
| Complete parent typed artifact | 06963666c48236b351659a94a2ca68d57a7beb044a61b45ac0f3687210f1b951 |
| Complete candidate typed artifact | 5148de5ad9a89ffa63f97207006ff05f1b8990faa959dddc2d5623b5ed0587c1 |

Native readback verifies every candidate and restored tensor word. The native component parses and transforms the safetensors view; it does not parse or regenerate the outer gzip JSON checkpoint. The separately recorded host gzip rollback demonstrates that different container-level operation. These identities are never conflated.

## Existing F64 implementation reused

No dtype extension or new build was necessary. Fixed upstream source at commit `ffc085a6bd719bad530e5b6ff3f2c7d221597a01` already contains finite F64 support in `src/mcp/weight_tensor.rs` and `src/mcp/weight_artifact.rs`. The initial connected tool description lagged that source capability.

This run used the separately retained Runtime binary SHA256 `1a02551386a9f2f02723c98f816470ebd836348cd5a30061e010219d0a633b52`, 61,627,936 bytes. Its documented source commit/tree are `3c9ee04059f2e9b5f7258b9f1ed7fa6e80e8283d` / `0239a5b8aacf88df4aad5a074962e19b7486b4a6`. The executable's full identity and unchanged descriptor were checked before execution, and the actual isolated `tools/list` contract was checked for F64 support before any model tool call.

The subprocess used only a new research root, new configuration and new controller state. No installed server, production model, current access configuration or resident worker was changed. The retained historical binary is not represented as a new build of today's full main tree.

## Actual sequence

1. Verify all source pins and 147 pairs of old/new F64 words. Construct parent and expected candidate typed views.
2. Ask the native Runtime to inspect and read the parent tensor, then open a retained immutable model session and read its full snapshot.
3. Submit all 147 exact element-byte entries to `weight_artifact_patch`, including the 60 no-ops. The result changes 606 individual bytes; 87 changed words does not mean 696 changed bytes.
4. Repeat the exact request and verify the same artifact ID and `reused=true`. Read the native candidate and verify all 147 words against the actual checkpoint projection.
5. Read the old session snapshot again and verify that it still equals the complete original parent.
6. Apply the candidate only to the host's isolated active file. Invoke the exact HIA quality ELF on the retained first-holdout static Direct/E6 pooled comparison. The observed rejection mask is 30.
7. Call `weight_artifact_restore` on the native patch ID. The Rust runtime applies its retained inverse manifest, creates a new artifact and requires its complete hash to equal the parent.
8. Inspect/read the restored tensor through native tools, restore the isolated active file, and verify full-byte equality to the 1,656-byte parent. Close the subprocess normally.

| Native Runtime tool | Actual calls |
| --- | ---: |
| rea_inspect_model | 3 |
| rea_read_model | 3 |
| rea_model_session_open | 1 |
| rea_model_session_query | 1 |
| rea_model_session_read | 2 |
| weight_artifact_patch | 2, including one exact retry |
| weight_artifact_restore | 1 |
| Total | 13 |

There was one separate HIA quality call. The MCP initialize and tools/list requests and initialized notification are retained in the transcript and are not counted as model tool calls.

## Quality and authority boundary

The quality input is the actual first-holdout Direct/E6 failed numerical diagnostic, private receipt SHA256 `b9b273550a13dd06816749f1eee9c8a9dbf8ab5a965fd12d105c1747cdd8951c`. Its explicit scope-2 input exercises the native numerical inequalities; external statistical validity remains false and the full heldout packet builder was not called for that historical first study. The candidate is rejected. No native edit receipt establishes scientific quality, independent-environment dominance, production NDU qualification or deployment authority.

Rust performs immutable tensor storage, exact replacement and recorded inverse. HIA performs the scalar quality decision. Python performs typed input serialization, MCP coordination and the isolated active-file compare-and-swap. This is not a claim that the whole transaction or full Actor executes in HIA.

## Evidence and cost

The durable run exited 0 with complete, untruncated logs. The MCP child exited 0, without forced closure, an unresolved request, stderr output or a trailing partial line. The public result is `NATIVE147_RESULT.json`, SHA256 `d2f3e7fbd12afa0f585fd5353d4e389298954cf8939c368e3e5f6cf90bc1a1e8`; private result SHA256 is `9cf530e2e3b51522a0b7aaf2eb6ed4e2933d05a11344e3ef8283ec00ba35f5e9`.

Measured transaction wall time was 1.4478900019 seconds. Accounted self CPU was 0.308027 seconds and reaped-child CPU 1.083892 seconds. These measurements exclude prior build, transport, research, training and inference costs. No speedup or total research-cost claim follows.

An earlier preflight selected a static comparison that was absent from the clock-gated comparison family. It failed before Runtime or HIA startup, with no native tool or model mutation. Its source, durable failed log and exact correction are retained. The corrected run binds the actual first-study static Direct/E6 record. No assertion was weakened, and no scientific data were regenerated.

## Reproduction

The exact executed source is `run_native147.py`; it intentionally pins this actual research fixture. The complete private archive contains its input manifest, original word manifest/payloads, saved quality receipt, HIA ELF, isolated config, raw MCP transcript, Runtime artifacts, inverse manifests, snapshots and failed preflight.

Obtain those owned inputs and the exact retained Runtime binary, configure a new absolute research root with `controller_workspace_roots` containing only that root and a new `state_dir` beneath it, and keep `weight_workers={}`. The run refuses an existing output directory.

```sh
python3 run_native147.py --root /path/to/new-research-root --binary /path/to/pinned/hepta-runtime
```

The small stdio client has bounded input/output and a frozen seven-tool allowlist. It does not retry an unanswered mutation. The one retry in the successful experiment follows a confirmed patch response and verifies the native idempotent artifact semantics.
