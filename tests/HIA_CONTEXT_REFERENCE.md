# Offline source replay of the context experiments

Use Node 18 or newer and the exact Hepta checkout
632c7a928a762b2de842fed56f4d658ad07ff675.
The script reads files from this directory and from that checkout.
It executes HIA source in a JavaScript reference interpreter.
It never launches the emitted x86-64 code, a Worker or an installed
controller. It needs no compiler binary, SQLite service or Python setup.

```bash
node tests/check_hia_context_reference.mjs "$ROOT"
node tests/check_hia_context_reference.mjs "$ROOT" extended
```

The bounded interpreter follows the scalar backend in
check_hia_source_execution.mjs. Its local list admits thirteen source
identities. The HIA v2 frontend expands five readable experiment
programs. The reference adapter assigns numeric identifiers, checks
the renamed identities and requires identical flat images from both
forms before evaluating either result.

Both modes replay the immutable SDK decision and consumer reports,
check the six source selections, and assemble the corresponding scalar
objects. They regenerate both parser rewrites and compare the
original and both revised HIA programs on 78 descriptor inputs.
These parser fixtures use the public tool names. Captured SDK messages stay private.
All 160 descriptor bytes, scratch bytes and return lengths must match.
The script separately checks the four measured parser timing frames
in hia_request_workload.json. Each requires keeping the original. The
four additional timing frames in hia_scan_workload.json must favor the ASCII candidate only
for the sustained forecast and holdout projection.

The replay separately compares the original and revised ASCII helpers.
It checks f3 on all 256 initial bytes. For f22, f28 and f37 it checks
all 256 byte values in each of the eight positions of an otherwise
plain chunk, plus 678 cases per helper at varying lengths, escape
sequences and Unicode tails. The f37 comparison also checks the full
pre-filled 32 KiB scratch buffer. These 8,434 comparisons preserve the
full 64-bit result. They exercise a finite input set and supply no
machine-code proof.

Extended mode also computes the two large source-pair digests through the
HIA stream helper, then runs the HIA selector and bounded assembler
on the original and both revised request parsers. It checks six additional
flat and ELF digests. Allow several minutes for this mode.

This is a source-level cross-check of both parser experiments. Neither
mode measures hardware speed or establishes support for a native
runtime on the host that runs Node.
