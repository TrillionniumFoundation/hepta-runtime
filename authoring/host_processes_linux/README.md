# Native Linux process-list owner

This slice executes the `host_processes` Linux owner with the pinned HIA B3
compiler and repairs a timestamp mismatch with the unchanged original helper.
It does not register the public MCP route or qualify removal of the old stack.

## Clock correction

The original `process_ops.py` calculates `int(time.time() * 1000)`.
CPython first converts its signed nanosecond clock with
`PyTime_AsSecondsDouble`; the multiplication by 1000 also rounds in binary64.
Integer division of nanoseconds by one million differs at some boundaries.
For example, seconds `1796635800` and nanoseconds `999900` produce
`1796635800001` in the original, while the previous HIA owner produced
`1796635800000`.

`clock.pseudo` authors HIA integer-to-binary64 conversion with round-to-nearest,
ties-to-even, calls the existing HIA binary64 multiplication/division closure,
then truncates toward zero. It also handles negative valid `PyTime_t` values
and rejects out-of-range signed nanoseconds. No floating point calculation is
delegated to Python at runtime.

`author.py` admits the exact prior source
`8d9d1f0497b62a7cfe4140153f3bf168394051d251156e15e1e3a26c0c9db5b7`.
All 48 original functions other than `f22` remain AST-identical. Every imported
arithmetic function is checked against its source after inverse renaming.
The original owner used only v8 instructions despite its v9 schema header;
the new owner uses the v8 schema supported by the pinned compiler. The
generated composition records both checks and all input identities.

To reproduce authoring, obtain the original source from retained Git history
and run:

```sh
python authoring/host_processes_linux/author.py \
  --runtime . --hepta /path/to/Hepta \
  --baseline /path/to/original-host-processes-linux.hepta \
  --output /new/authoring-output
```

## Native execution evidence

The committed report at
`tests/hia_native/host_processes_linux/evidence/ai395-v3-report.json` records
353 passing cases against actual native code. Its SHA-256 is
`abe80dfdda6ac0a6272800701d63d9925f0ac3bdf26e83389ad85263949f97b4`.

The cases cover 36 pagination/limit combinations, three partial-read sizes,
five interrupted syscall classes, six malformed requests, seven malformed
acknowledgements, two capacity refusals, a live process start identity,
286 clock comparisons using the running CPython interpreter's actual exported
`PyTime_AsSecondsDouble` routine, and seven clock range refusals. Fixture cases
include disappearing entries, malformed stat records, Unicode whitespace,
invalid UTF-8, newline normalization, JSON escapes, and long process names.
The fixture observer transports the six HIA-selected Linux effects. It does
not implement process parsing, sorting, pagination, identity checking or JSON.
If a malformed acknowledgement leaves an open descriptor, observer recovery
is recorded separately and is not credited to HIA.

The native image is 178339 bytes with SHA-256
`fe02a9af59facb38bbda2ff9d97319f10d38a0f6d2647678e549d4290bfdcb96`.
It was compiled by Hepta commit
`d3e2c90173cf733e42b299d0c4274df4b593a12f`, B3 SHA-256
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`,
using the compiler-cache identity fix. The generated owner is 153121 bytes,
SHA-256 `07f3383c189beb82419c70a9e2126a875493705bf5f1d567f77ec9035255f84f`.

The complete per-case request, response, original response and effect trace
remain on ai395 at
`/home/qq/hia-host-processes-24a982-20261207/qualify-v3`.
Durable job `1a24fe5c61a-e37d-17117` exited zero with empty stderr.
The earlier v9 compilation refusal and the pre-fix boundary mismatches remain
at sibling paths `qualify-v1` and `clock-probe-v1`; they were not relabeled as
successful qualification.

To execute the private observer from a fresh output directory:

```sh
python3.14 tests/hia_native/host_processes_linux/qualify.py \
  --source . --hepta /path/to/exact-d3e2c901-Hepta \
  --bootstrap /path/to/pinned-bootstrap --output /new/native-output
```

## Standalone helper, SSH wire and result continuation

`build_helper.py` links the exact HIA image into a 184680-byte static Linux ELF
with SHA-256 `0768c2c32bef1f8df10a6f7666d310060a3b931b88e7b7f204bd03af5d585fd5`.
`helper.S` transports the six requested effects and owns the stdin/stdout
boundary. The ELF has no dynamic interpreter, needed libraries or relocations.
`qualify_helper.py` passed 21 live cases, including a stable process start
identity, byte-at-a-time stdin, invalid frames and actual syscall observation.
The trace contains one `execve` of this ELF and no child creation.

`qualify_wire.py` executes the existing `host_processes_wire.hepta` unchanged.
Nine controls verify the exact original 12 SSH argv entries, explicit fixture
environment, 32-byte helper stdin, and rejection of damaged custody fields.
The preinstalled helper path is supplied by an explicitly marked fixture
bootstrap receipt; this fixture does not establish production bootstrap
installation. The current fixture binds the actual helper's byte length.

The HIA-produced command, environment and stdin were transported unchanged by
a Python observer on `main` through its existing `ai395-lan` connection.
The native helper returned PID 1, `systemd`, UID 0 and the exact start identity
also returned by the installed original public tool. The timestamp is compared
separately by the component clock tests because the two process-table samples
occur at different times. The observer's SSH job exited zero with empty stderr.

`qualify_result.py` then supplied those actual captured stdout bytes to the
existing HIA result continuation and its four native children: strict JSON
diagnostics, JSON value parsing, lexical pretty printing and process errors.
All 18 cases passed, including the real helper response, ten JSON values,
three process errors and four malformed JSON documents. The real response
exercised retained result delivery: a too-small parent span is grown and the
same completed child result is delivered again without repeating the child.
No Python JSON result is substituted for a native result; Python's formatting
is used only for independent comparisons of the tested values.

The committed readelf text normalizes trailing whitespace; its raw output remains with the remote build.

Build and execution reports are committed under
`tests/hia_native/host_processes_linux/evidence`. Complete raw cases remain
under the ai395 session directory in `helper-v1`, `helper-qualify-v1`,
`wire-v2` and `result-v2`. The main SSH capture is retained at
`/tmp/hia-host-processes-24a982-20261207`.

`author_capture.py` derives `asm/public_host_processes_ssh.S` from the pinned
existing public SSH carrier. The full transformation can be inverted to the
original bytes. It retains mapping, submit, capture, release, reset, drop,
shutdown and join behavior, uses one source-bound helper bundle, and copies
the `HPCPR001` 64-byte result header required by `host_processes_call`.
Its composition records a source derivation, not completed public or native
actor execution qualification.

## Scope remaining

The public `host_processes` route remains unregistered. Its existing parameter,
call, configuration, wire and result source modules still require the complete
native capture transport and public adapter/global-slot integration. The
real SSH success above uses an external transport observer; the production
capture future, bootstrap installation and public dispatch still require
their own integration evidence. Darwin
semantics also remain outside this Linux owner. These passing component cases
do not qualify production activation or deletion of the original runtime.
