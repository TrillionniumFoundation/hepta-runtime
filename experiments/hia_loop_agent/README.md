# Local HIA whole-loop MCP bridge

This optional stdio server connects a fresh agent to the [pinned Hepta implementation](https://github.com/TrillionniumFoundation/Hepta/tree/47b4604ace857f726c42e679b1e7b8ff871d4439/experiments/hia_portable_agent). It does not register a Worker or touch an installation. Use a trusted clean checkout of the pinned commit, its project dependencies, Python 3.12, mcp 1.29.0 and z3-solver 4.15.4. The host is Linux x86-64 with executable memfd support. Set X to the [loop experiment](https://github.com/TrillionniumFoundation/Hepta/blob/47b4604ace857f726c42e679b1e7b8ff871d4439/experiments/hia_portable_agent/LOOP.md) assembler with SHA-256 `f53305e5a323337b8cd9c845fde25efbc2f52c1b7e30e831cd88f32004323a7a`.

```bash
D=experiments/hia_loop_agent
"$PYTHON" -IB "$D/bridge.py" --hepta "$HEPTA" --assembler "$X"
```

Use this command as the local MCP process. The checkout and assembler are launcher settings. The protocol cannot set either path.

1. Call `hia_fused_guide` with an empty object. Read the exact batch ABI, syntax and the example.
2. Call `hia_fused_inspect` with the complete source and explicit mode. Review the returned source, Core digest, expression, mode, row layout, target and strategy.
3. Call `hia_fused_build` with the confirmed proposed_build object. It accepts only the frozen recommendation. For agent-selected alternatives use the [explicit service](https://github.com/TrillionniumFoundation/Hepta/blob/47b4604ace857f726c42e679b1e7b8ff871d4439/experiments/hia_portable_agent/LOOP_MCP.md).
4. Recheck both returned artifacts locally as in [trial.py](trial.py). Call `hia_fused_check` with the same request and the three independent digests. Compare the rechecked receipt before retaining artifacts.

Each build and recheck invokes a single 59,465-byte HIA program for strategy, ELF object encoding and linking. Its identity appears at the top level as pipeline_sha256. The emitter and linker fields inside the receipt identify the reference stages for independent comparison. The bridge verifies the returned frame and reconstructs the reference receipt in Python. The client reuses the checker in its own process. The server never loads the returned shared library. No timing, signing or deployment authority follows from the result.

The scalar Core v8 program exports combine and folds two to six u32 or u64 inputs with wrapping addition or subtraction. The caller must separately select stream or chain and meet the new ABI. Each valid table has exactly 32,768 rows of six little-endian u64 words. Disabling the count check, guessing the reduction from a scalar function or assuming an arbitrary caller supplied a readable table is outside this profile.

## Reproduce

```bash
set -eu
umask 077
T=$(mktemp -d)
"$PYTHON" -IB "$D/trial.py" --hepta "$HEPTA" --assembler "$X" > "$T/result.json"
cmp "$T/result.json" "$D/result.json"
```

[Two fresh sessions](result.json) repeat the same 1,010 calls each. Each session binds 248 object and image pairs and rejects 248 unconfirmed choices, 12 wrong digests and four changed source identities. It then repeats the final successful build. The recorded decisions describe a fixed offline strategy on one workload family.
