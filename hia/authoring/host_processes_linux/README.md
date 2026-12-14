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
Its composition records the source derivation. Execution evidence is bound
separately to the actual compiled image and the particular execution below.

## Native capture, bootstrap installation and original-child lifecycle

The real capture test exposed one adapter error: `HSSRES01+80` contains the
original SSH actor's request generation, whereas `HPCPR001+56` is reserved.
Copying the generation made a successful capture fail the existing HIA call
owner's reserved-field check. The carrier now leaves the reserved field zero.
The derivation records this exact change and still reconstructs every original
carrier byte after inverse transformation. The HIA call validation is unchanged.
The failed first actual capture and its nonzero reserved field remain in
`ai395-capture-qualify-v1-FAIL.json` and
`ai395-capture-qualify-v1-wrong-reserved.bin`.

`build_capture_fixture.py` freshly links the exact qualified SSH actor, the
HIA bootstrap and wire images, the fixed HIA helper bundle and the production
capture carrier into a private static executable. The complete actor was
rebuilt from its five HIA policy modules using the pinned compiler; its
572096-byte ELF retains SHA-256
`3a89b93927af134804aa2e5c7e7ca97d644e2310004d3b03f61757e90f5f9dfb`.
The corrected fixture is 858384 bytes, SHA-256
`230780d92743aea3f0f43ef5c3d794451515ab607e98847b00e426067cc15583`.

`qualify_capture.py` reuses the repository's retained private SSH fixture.
It runs as the original non-root UID in a private mount namespace, with an
isolated loopback SSH listener and temporary keys. Only the fixture's namespace
sees its SSH configuration. The server's helper staging directory is also a
private mount over `/tmp`; the account's real configuration, known hosts and
public temporary directory are not changed. Python sets up and observes this
fixture; the actual capture path executes the native fixture and `/usr/bin/ssh`.
The HIA bootstrap uploads all 184680 helper bytes, checks the received size,
executes that helper, and removes its staging directory.

Four actual native cases passed on ai395 in durable job
`1a2500ff68a-e37d-174cd`, with zero exit status and empty stderr:

- A real PID 1 sample matches the independently executed original process
  helper's complete result except for the time of the two separate samples.
- Pagination after the maximum allowed PID returns the original empty-page
  shape and cursor.
- Dropping the original caller while the private remote command is blocked
  cancels and reaps the original SSH child and completes the original join.
- The original twenty-second deadline returns transport reason 703 with no
  partial output, then reaps the original SSH child and completes the join.

`read_capture.py` reads the completed records without executing an application
again. It verifies each exact image and trace identity, the original non-root
namespace, exactly one successful SSH exec and one successful original-child
reap per case, and exactly one signal to the owned child for cancellation and
timeout. All four original-child receipts passed in job
`1a2501271b1-e37d-1750b`. The account SSH hashes and modes match before/after,
the owned helper staging directory is empty, and both temporary private keys
were removed. The reader report retains every non-pending syscall event and
the complete trace identities; full raw traces remain in the remote directory.

The reports under `tests/hia_native/host_processes_linux/evidence` include
`ai395-capture-fixture-v3-BUILD.json`,
`ai395-capture-qualify-v2-report.json` and
`ai395-capture-read-v1-report.json`. Complete raw inputs and outputs remain at
`/home/qq/hia-host-processes-24a982-20261207/capture-qualify-v2`; the prior failed
capture remains in `capture-qualify-v1`. The native capture report SHA-256 is
`25ffd754e1cd780df14084b629acd9ef5409f1c878dd3f2da4ad8052363a4477` and
the pure reader report SHA-256 is
`003c3e4c012d81552a1b934c199e163b7673e1b415e8a8d24fb26b1868068d05`.

To reproduce in fresh output directories on Linux with the original non-root
UID and the same isolated-fixture privileges:

```sh
python3.14 authoring/host_processes_linux/build_capture_fixture.py \
  --runtime . --compiler /path/to/exact-d3e2c901-Hepta \
  --bootstrap /path/to/pinned-bootstrap \
  --library /path/to/exact-ssh-direct-owner.elf \
  --helper /path/to/host-processes-helper --output /new/capture-build
python3.14 authoring/host_processes_linux/qualify_capture.py \
  --runtime . --build /new/capture-build --output /new/capture-execution
python3.14 authoring/host_processes_linux/read_capture.py \
  --runtime . --build /new/capture-build \
  --execution /new/capture-execution --output /new/capture-read
```

The retained capture frames also passed through the five actual HIA result
images with `qualify_result.py --native-capture`. The successful and empty
responses produced their exact pretty-printed results; the real timeout
selected only the native error child and returned the fixed actor's original
reason-703 text. Successful oversized output again used retained delivery.
These three checks read the completed capture without repeating an SSH
application or timeout. Job `1a25017d697-e37d-17598` exited zero with empty
stderr. `ai395-result-capture-v1-report.json` has SHA-256
`3a39e2dde930ad674fcef7af5771ef00f375d4d99483c8a25005465dea0afd01`;
the exact requests, result frames and child receipts accompany it.

```sh
python3.14 authoring/host_processes_linux/qualify_result.py \
  --runtime . --compiler /path/to/exact-d3e2c901-Hepta \
  --bootstrap /path/to/pinned-bootstrap \
  --native-capture /completed/capture-execution --output /new/capture-result
```

## Scope remaining

This component's evidence does not qualify the complete public `host_processes`
route. Public adapter/global-slot integration must connect the existing HIA
parameter, call, configuration, native capture and result owners and exercise
the final public JSON response. Production configuration and target-host
qualification remain separate from the isolated loopback listener. Darwin
semantics remain outside this Linux owner. These passing component cases do
not qualify production activation or deletion of the original runtime.

Current Unix `ssh_direct.rs` uses `capture_ssh_owned` with an independently
owned master and isolated process groups. That path is broader than the
fixed direct actor tested here. Its endpoint setup permit, private socket
directory identity, peer-credential and HELLO/ALIVE readiness, exact master
and slave groups, diagnostics drain, and retained cleanup failures must be
implemented and qualified before claiming current Unix transport replacement.
The current Unix outer deadline message also differs from the frozen direct
actor's reason-703 message. The new result evidence explicitly sets
`current_unix_master_transport_qualified` to false; a passing direct capture
must not hide this remaining ownership and error-contract work.
