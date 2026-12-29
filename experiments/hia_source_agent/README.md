# Direct HIA source assembly for an agent

Use this opt-in local service to assemble a program from source and return
its Linux x86-64 ELF. The caller selects the startup profile explicitly.
The service never starts the submitted program. It has no install, deploy,
network or file-write action. The client owns the returned bytes.

## Setup

Build the [HIA standalone tools](https://github.com/TrillionniumFoundation/Hepta/tree/a2f28ea9a35354ce76457f73071683b85b34a960/examples/hia_selfhost_capacity/standalone)
at the linked commit. Use a trusted, private build directory. Set HEPTA
to that checkout, PYTHON to a Python with the Hepta dependencies and
`mcp==1.29.0`, and T to an empty directory on Linux x86-64. From
this directory in hepta-runtime run the following.

```bash
set -euo pipefail
D="$HEPTA/examples/hia_selfhost_capacity/standalone"
env -i /bin/bash "$D/build.sh" "$HEPTA" "$T/build" | cmp - "$D/build.log"
env -i /bin/bash "$D/profile.sh" "$HEPTA" "$T/build" "$T/profile" | cmp - "$D/profile.log"
args=(--hepta "$HEPTA" --tools "$T/profile")
printf '%s\n' '{"tool":"hia_source_guide","arguments":{}}' |
    "$PYTHON" -IB server.py "${args[@]}" --transport json
"$PYTHON" -IB server.py "${args[@]}" --transport mcp
```

The final command is the stdio server. Configure the MCP client with
the same executable and arguments, using absolute paths. JSON lines
exposes the same operations for callers without MCP.

## From no prior HIA knowledge to a checked product

1. Call `hia_source_guide` with `{}`. Copy the v2 example in `result.example`.
   It reads the first eight bytes, adds 17 using wrapping arithmetic
   and returns eight bytes. A shorter input returns an empty output.
2. Call `hia_source_plan` with the example in `source`. Inspect effects,
   parameter and return counts, source and Core digests, and capacities.
   This step checks the public hosted frontend and the native reader
   plus canonicalizer. It does not promise that emission will succeed.
3. Send the unchanged source, the returned `plan_sha256` and a
   `profile` to `hia_source_assemble`. The tool assembles the source,
   the reader's field-ordered Core and its sorted Core. It returns the
   bytes in `elf_base64` only when all three products agree.
4. Decode the bytes, compute SHA-256 locally, and pass the digest as
   `elf_sha256` alongside the same three arguments to `hia_source_check`.
   This runs the checks and assemblies afresh. A stale plan or digest
   from the other profile is refused. No stored session is required.

| Profile | Maximum stdin | Output buffer | Work buffer |
| --- | ---: | ---: | ---: |
| compact | 1 MiB | 1 MiB | 1 MiB |
| large | 8 MiB | 8 MiB | 16 MiB |

These are capacities of the produced program. A program can observe
them. Keep them fixed when comparing two proposed optimizations.
The tool accepts up to 65,536 ASCII source bytes, v1 or v2, unprefixed
v9 `selfhost_exec`. It requires the two Core forms to fit 1 MiB and
stays within the small shape bounds for a meaningful profile choice.
The separate [standalone build](https://github.com/TrillionniumFoundation/Hepta/blob/a2f28ea9a35354ce76457f73071683b85b34a960/examples/hia_selfhost_capacity/standalone/PROFILE.md)
can process much larger programs. This agent interface uses the
ordinary hosted language budgets.

## Verify

```bash
"$PYTHON" -IB trial.py "${args[@]}" | cmp - trial.json
```

On both Xeon and Ryzen the [same receipt](trial.json) covers two fresh
JSON processes and two fresh SDK sessions. Each session has 14 successful
and 16 refused calls. The driver independently checks the exact ELF
hashes for [the arithmetic example](sum.hia.inc) and [the capacity
probe](lengths.hia.inc) before executing those fixed examples only.
The 28 calls include exact limits and one byte beyond. The v1 spelling
of the arithmetic example has the same Core and both products as v2.

The implementation trusts the local installation and tool directory.
Identity is checked at startup. The hosted verifier, Python plumbing and
MCP SDK remain dependencies. Comparing related assemblers or repeating
a build cannot prove machine-code correctness. A profile is not a
sandbox, a performance ranking or authorization to run a product.
