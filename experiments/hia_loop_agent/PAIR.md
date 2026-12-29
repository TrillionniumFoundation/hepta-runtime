# A local agent can assemble a pair of Linux programs

Use [pair_bridge.py](pair_bridge.py) with a trusted, clean [Hepta checkout](https://github.com/TrillionniumFoundation/Hepta/tree/a3b05d17d91020620cb13b0b07c62a414d56752e). The trusted launcher supplies the checkout and assembler paths. The agent supplies a small typed arithmetic kernel, an explicit batch reduction and a complete proposal. No output file is executed by the server. It requires no listener, device, installed Worker or service configuration.

## Run

Use the Linux x86-64 setup in [README.md](README.md) with the Hepta revision above and the same X assembler. Set PYTHON to an absolute Python 3.12 with mcp 1.29.0, z3-solver 4.15.4 and the project dependencies. Set HEPTA and X to the absolute paths.

```bash
D=experiments/hia_loop_agent
"$PYTHON" -IB "$D/pair_bridge.py" --hepta "$HEPTA" --assembler "$X"
```

Use that as a local stdio MCP process. For a reproducible client run, from the Runtime root execute

```bash
set -eu
D=experiments/hia_loop_agent
T="$(mktemp -d)"
"$PYTHON" -IB "$D/pair_trial.py" --hepta "$HEPTA" --assembler "$X" > "$T/report"
cmp "$D/pair-result.json" "$T/report"
```

## Call sequence

1. Call `hia_pair_guide` with an empty object. Read the source example, table shape and two reduction definitions. The only targets are static ELF64 programs for Linux x86-64 and AArch64.
2. Call `hia_pair_inspect` with the source and the requested `stream` or `chain` reduction. Verify the HIA proposal. The x86 companion hint describes an intermediate object and library. The final programs have separate identities.
3. Confirm both targets, reduction and strategy by sending the complete proposed_build to `hia_pair_build`. The server binds each program to the business Core, calls the [read-only HIA inspector](https://github.com/TrillionniumFoundation/Hepta/blob/a3b05d17d91020620cb13b0b07c62a414d56752e/experiments/hia_portable_agent/INSPECT_PAIR.md) on the complete pair, checks companion objects, then returns four base64 strings and a receipt.
4. Decode both programs, the x86 frame and the ARM object. Locally repeat admission as in [pair_trial.py](pair_trial.py), compare the full receipt and compute all five digests. Send the confirmed request with those digests to `hia_pair_check`. Compare the rebuilt receipt.

All arithmetic wraps at 32 or 64 bits. Callers must separately opt into a 32,768-row, six-word table followed by EOF. The static programs consume exactly 1,572,864 bytes and produce one little-endian u64 on success. A nonzero exit or a different output length must be discarded.

[Observed](pair-result.json) across two fresh sessions, each session checked all 248 requests, including v1 and v2 source forms, and made 1,018 calls. Per session, the client also tested 248 conflicting strategies, 20 changed digests and four changed source identities. The second session reproduced the first transcript and result digests. The policy was measured on x86-64. This test does not train a new policy, infer a reduction, benchmark ARM hardware, approve execution or deploy artifacts.

## Start from the self-hosted assembler

The same server also accepts the [declarations assembler](https://github.com/TrillionniumFoundation/Hepta/tree/6172be1a3f1e6768f0872446122abdd80c40502f/examples/hia_selfhost_capacity/declarations) with SHA-256 `1c92bc0efa3059bbecb4a8ccbb64eab6ae655d2ae38bf1aa5b65f453d5a50367`. Keep HEPTA on the a3b05d1 source checkout. With D and T as above, set N to the absolute path of the new second/compiler file.

```bash
"$PYTHON" -IB "$D/pair_trial.py" --hepta "$HEPTA" --assembler "$N" > "$T/native"
cmp "$D/pair-selfhost.json" "$T/native"
```

This route directly builds the policy, both standalone emitters, the x86 frame producer, the ARM object producer and the HIA inspector. It checks all six tools against the existing identities. The assembly text, canonical text and Core JSON must produce byte-identical images. The older X compiler is never called by this route.

In [these two extra sessions](pair-selfhost.json), the products_sha256 field agrees with the X run over all 248 rows of the four-file manifest. The assembler field in each receipt changes, so receipt hashes and complete transcript hashes differ. The HIA helpers run in local processes. Python still validates source, controls MCP, runs the secondary verifier and checks the return values.
