# One HIA seed to a checked platform and a context selector

Use a trusted checkout of Hepta at `bd83e57e522d5717e22e8b2bd2aded9208f0caaa` as H.
Run from the runtime root on Linux with Node 22 or later, Python 3,
util-linux and either an AArch64 CPU or qemu-user. Work stays in a fresh
private directory. No network or deployment is required.

```sh
set -euo pipefail
umask 077
W=$(mktemp -d)
node experiments/hia_call_bootstrap/run.mjs "$H" cold > "$W/builder"
D=experiments/hia_native_roundtrip
TMPDIR="$W" node "$D/run.mjs" "$H" native "$W/builder" "$W/gate-linux" > "$W/core.json"
cmp "$W/core.json" "$D/expected.json"
D=experiments/hia_simd_context
python3 -ISB "$D/install.py" "$W/gate-linux" "$W/kit"
python3 -ISB "$D/replay.py" "$W/kit" | cmp - "$D/results.json"
```

Use `qemu` in place of `native` on Linux x86-64 with
`/usr/bin/qemu-aarch64`. The expected receipt came from the QEMU run.
The platform workflow compares it separately on a Linux ARM64 runner.
The receipt excludes host timings and includes source, Core and tool hashes.

## Which program does the work?

Only the 327,680-byte single-module assembler seed comes from the
JavaScript evaluator. A previously verified copy of that seed also suffices.
From then on HIA-generated ELFs parse HIA, admit Core, render canonical
assembly, assemble individual modules, link and rebuild the platform and
materialize the selector. The Node controller applies pinned source edits,
starts processes, concatenates complete ELF files and compares the results.
It performs no instruction selection or application optimization.

1. Use the seed to build a standalone assembler and an assembler with a
   larger input layout for the linker. Build the HIA linker with the latter.
   Independently bind all 11 input images to existing object references.
   Feed the 3,538,944-byte concatenation to the linker. Pin its 3 MiB ELF
   before execution. Build the selector from its HIA source.
2. Use two more command profiles to build the HIA v1 frontend, standalone
   renderer and Core admission command. The admission wrapper calls the
   original entry and returns its unsigned status in one little-endian u64.
3. Parse, admit and render all 21 sources, including the original renderer,
   the v2 frontend, the assembler, the admission command and the policy
   module itself. Compare each recovered text byte for byte with its input.
   One pass covers 4,706,014 bytes of text and 11,636,902 bytes of Core.
4. Rebuild the platform from its 11 restored modules using the platform
   itself. Rebuild the small assembler from its own restored source. Use
   the new small assembler to independently repeat the link and compare.
   Rebuild the other commands and the selector from restored sources.
5. Repeat with the successors. Compare both rounds of Core documents,
   and check final tools again. This makes 202 tool calls, including 43
   successful admissions, three links with 33 intermediate images and
   three matching selector images. Four CLI requests must fail silently
   and a truncated Core must return an explicit rejection status.
6. Hand off the final selector only after all these checks. The independent
   stdio replay compares actual selection decisions and frame digests.
   A proposal remains advisory. No candidate payload is executed.

## Boundaries

The largest Core document is 1,299,755 bytes. The original 1 MiB input
layout rejected it. The source generator updates the HIA startup records
for the input, its checked copy, output, work, guards and segment extent
together. Each command starts in a fresh process.

| Command | Input MiB | Output MiB | Work MiB |
|---|---:|---:|---:|
| Frontend and renderer | 2 | 4 | 16 |
| Admission | 2 | 64 | 16 |
| Linker | 4 | 4 | 4 |

The standalone renderer initializes the existing node and depth budgets
to 196,608 and 128 after the original checks. The admission index and
node table use the larger output arena. The official library sources
and the command's admission rules are unchanged.

These are exact round trips on canonical v1 inputs. The v2 frontend is
itself written in v1. Arbitrary comment preservation, correctness of the
seed, a formal semantics of the full ISA, all operating system behavior
and independent verification of the generated instructions are separate
obligations. The Python MCP host, the JS controller and the one-time cold
evaluator remain outside the self-compiled set.
