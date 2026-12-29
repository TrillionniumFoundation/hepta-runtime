# Direct ARM64 object check with Hepta a1cba58

This test uses an ordinary Worker on Linux x86-64 to build Android ELF64
and macOS Mach-O objects. It does not use SSH, start a service, change
operator settings or contact a target device. The original
[SSH exporter](ARM64_SIX_OWNER_SUBJECT_EXPORT.md) still requires the actual
Rust controllers, the original Worker owners and its separate deadlines.

## Reproduce

Use a clean Hepta checkout at
`a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b` as `HEPTA` and a separate clean
Runtime checkout at `48532f57f92e9ea1b30174df2f2efdd168a1ee92` as
`RUNTIME_SOURCE`. Run the new command from the checkout containing this
document. Its input is the reviewed earlier Runtime source. The program
checks the exact source files it imports from that checkout.

Provide the original Hepta cold qualification receipt as `COLD` and its
independently supplied SHA-256 as `COLD_SHA256`. Keep the companion
qualification directory including the third compiler image at the recorded
location. Use a fresh absolute private output path outside the checkouts
and cold evidence. The interpreter needs jsonschema and z3-solver 4.15.4.0.
Use absolute canonical paths and a clean environment without native
component selectors. Keep the raw evidence private.

```bash
set -eu
python3 -IB tests/test_hia_arm64_subject_export.py -v
python3 -IB tests/test_hia_arm64_local_objects.py -v
python3 -IB tests/hia_arm64_local_objects.py \
  --hepta "$HEPTA" --runtime "$RUNTIME_SOURCE" \
  --cold "$COLD" --cold-sha256 "$COLD_SHA256" --output "$OUTPUT"
```

The local program checks 6,822 tracked Hepta files, reconstructs the Git
tree and checks the selected cold source map. The original Runtime build
functions prepare lowering, container, Core admission, JSON decoding,
JSON canonicalization and packet handling under the three original
60-second preparation limits. All six components use one cold compiler.
Each target has a separate Worker state, backend profile and installation
query before and after the requests.

The driver runs eleven integer fixtures per target with the original
60-second context limit up to object emission. Each call uses a fresh
Worker subprocess. It reads both the build receipt's object and the
published artifact. The references can differ and the bytes must match.
The hosted profile advertises Core admission and canonical object emission.
It does not enable evaluation, adoption, rollback or machine proof.

The independent supplied-object checker receives the actual canonical
Core bytes and emitted object. The original 15-second checker budget
covers all five SMT queries for one object. It expects satisfiable caller
preconditions and no counterexample to four properties of the modeled
integer function. These are private stack access, callee state and stack
pointer preservation, normal return through the restored link register
and the full zero-extended result in x0. The checker keeps every query
and validates its digest. The result depends on the specified object,
scalar model, caller assumptions and solver. It grants no execution
authority or guarantee for a linked program, operating system or device.

## Evidence boundaries

The fixed workload contains 868 cases per target. The local test checks
the workload and produces objects. It executes no target instructions.
The 22 object digests can be compared with
[the earlier platform measurements](https://github.com/TrillionniumFoundation/Hepta/blob/a1cba585fe93d51a3e2c8131bbfc5f362cd1b52b/experiments/hia_agent_audit/hia-platform-observation.json).
The Android comparison also binds the earlier USB trial at
`c075072bad3ac3f5d8034fe82f4987a2dbe0c660` by canonical Core, case file,
object and instruction hashes. Those device observations belong to the
earlier run. No LAN transport, application installation, production
release, iPhone run or new phone execution follows from byte equality.

The fresh uninterrupted run took 260.599 seconds for both target streams,
including owner preparation, 342 original requests, 22 supplied-object
checks, 110 SMT outcomes and the final source checks. This elapsed time
belongs to the local test only. The separately configured SSH exporter
retains its original per-target clock and controller lanes. The objects
matched the prior local run and historical comparisons. The measured
backend hashes changed with the installation paths. All six owner records
had identical image, manifest, source and compiler digests. Preserve the
actual backend identity of each installation.
