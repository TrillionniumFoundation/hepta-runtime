# Isolated HIA source-pair observation

This experiment keeps [the default Runtime pairing](../../config/hia-source-pair.json)
unchanged. Its separate [candidate](candidate.json) selects Hepta
[`780d89b`](https://github.com/TrillionniumFoundation/Hepta/commit/780d89b6dd175fb9fbec183119b9fe23742c4c0b).
The Runtime source-pair checks correspond to
[`255bbc7`](https://github.com/TrillionniumFoundation/hepta-runtime/commit/255bbc77c3eaf94fa7fe79f32ffa7b52e1f821a9).
The Rust sources, Cargo inputs and tool catalog were unchanged from
[`28bcc3c`](https://github.com/TrillionniumFoundation/hepta-runtime/commit/28bcc3cf2a51cd0614c21a414a2e81b784299f82).

## Recorded result

In the [local observation](observed.json), enabling the offline fixture
changed the HIA count from 0 to 12. The candidate passed discovery and
the original 42-call scene. The shared image shrank from 17,816 to 13,720
bytes. The independent follow-up used two calls and checked the same
candidate image after rollback. Selecting the default Hepta revision in
place of the candidate, or supplying an incorrect binary digest, failed
before registration.

## Reproduce

Use a full, clean Hepta checkout at the selected commit, a Runtime checkout
containing this experiment and an ordinary Linux x86-64 development environment
with Python 3.12, GNU binutils and Rust 1.95.0. Leave optional HIA environment
selections unset. From the Runtime root, prepare the dependencies and the
default build.

```sh
python -m pip install jsonschema==4.26.0 z3-solver==4.15.4.0
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 cargo build --locked --bin hepta-runtime
sha256sum target/debug/hepta-runtime
```

Use the SHA-256 of the reviewed local build for `EXPECTED_BINARY_SHA256`.
Different build environments can yield different binary digests. Set
`HEPTA_ROOT` to the absolute path of the clean candidate checkout.

```sh
python -I -B experiments/hia_pair_observation/observe.py \
  --hepta-root "${HEPTA_ROOT:?}" \
  --expected-binary-sha256 "${EXPECTED_BINARY_SHA256:?}"
```

The script emits a JSON summary to standard output. Its independent temporary
stores disappear on exit. The issued manifest includes fresh artifact identifiers,
so its digest can change across runs. Do not reuse these references for live work.

## Interpreting the evidence

- The original source-pair checker uses a private copy of the candidate manifest,
  Runtime catalog and deployment contract. It checks the Hepta tree, index,
  working bytes and default installation, then reads the local Worker's
  `hia_describe` and `hia_read` results through the Worker request protocol.
- The Rust binary starts twice over stdio. An isolated offline fixture checks
  both disabled and selected registration. The selected `tools/list` is
  compared with the complete reviewed catalog. The only tool called through
  this transport is `effective_config`. No SSH connection is opened.
- In a separate local service, the original `hia-asm.v2` scripted loop imports
  an intentionally redundant baseline and a simplified candidate, checks Core
  admission, behavior equivalence and encoding, and runs both native images for
  all 256 unsigned byte inputs. It exercises conditional adoption, stale
  rejection, rollback and slot readback.
- After rollback the same session requests an independent Safe Core proof
  against the exact retained candidate Core, build receipt and final shared
  image. The original adoption did not require this additional proof. A smaller
  library establishes a size change only. Model costs and net benefit remain
  unproved.

A full Rust MCP to Worker run still requires a configured Linux host with
the original SSH and user-systemd resource controls. Runtime submits CPU
and memory limits for every Worker request. The detached launcher cannot
enforce them. The local observations confer no service or deployment
qualification.

## Emitter revision

The [second immutable profile](emitter.json) selects Hepta
[ed420bc](https://github.com/TrillionniumFoundation/Hepta/commit/ed420bcb02e64655a74f8b9b7da2a14124d73dc7).
The catalog matches the earlier observation. Both backend and Worker
identities changed, so this revision required fresh observations.
The [Rust registration and local execution](emitter_observed.json)
and the [52-call proof-required Worker scene](emitter_worker.json)
used the same build of Runtime as the earlier case.

To replay, point HEPTA_ROOT to that exact clean checkout. Pass
`--revision ed420bcb02e64655a74f8b9b7da2a14124d73dc7` to either
`observe.py` or [worker_scene.py](WORKER_SCENE.md). Omitting the
revision continues to use the original 780d89b fixture. Both are
isolated from the ordinary production source selection.

## ARM64 caller test revision

The [third profile](arm64_caller.json) selects Hepta
[b02a624](https://github.com/TrillionniumFoundation/Hepta/commit/b02a624f1e3d387968b826433644f0ba6c47061b).
Compared with the emitter revision the Worker identity changed. The
catalog and backend hashes stayed the same. The name identifies the
test change in Hepta. These observations still use Linux x86-64.

The [registration and local execution](arm64_caller_observed.json)
and [separate Worker scene](arm64_caller_worker.json) used a fresh clean
checkout. Both missing-proof requests were refused. The complete proofs
allowed the file-size tie, followed by adoption and rollback in the private
store. This exercise leaves the default deployment unchanged.

To replay both, select the matching checkout and append
`--revision b02a624f1e3d387968b826433644f0ba6c47061b` to each command
for `observe.py` and `worker_scene.py` above.

## Portable assembler revision

The [fourth profile](portable.json) selects
[Hepta 13127fd](https://github.com/TrillionniumFoundation/Hepta/commit/13127fddfeb53bae9c595f2df8f5b1cc92237fd9).
It adds experimental assembly paths outside the default Worker. The
Worker, backend and catalog digests match b02a624. The [registration and
local observation](portable_observed.json) and [separate Worker
scene](portable_worker.json) were repeated on this checkout.
Append `--revision 13127fddfeb53bae9c595f2df8f5b1cc92237fd9` to each
command with the corresponding HEPTA_ROOT.

The [companion slot comparison](../hia_slot_native_comparison/README.md)
covers the differences between retained and current native sources.
A separate [read-only query](../hia_slot_native_query/README.md) also
reproduced the same report and response bytes with Hepta 13127fd. The
new assembly targets are available through the private HIA command.
The selected MCP Worker still exposes 12 HIA tools. This experiment
does not add mobile execution to that service.

### Fresh source and Worker replay on the second Linux machine

The [second host summary](portable_replay.json) binds the 13127fd tree,
cold bootstrap, rebuilt tool hashes and the two original native suites.
It uses an ordinary private checkout with no active service or user
database. [The summary reader](portable_replay.py) checks the original
tool logs, helper selection, Worker state and published object hashes.
The four ARM64 linked text digests matched the first Linux qualification.
The Ubuntu tool names differ from the Debian ones.

Use a new absolute private directory W, with matching Hepta at W/source.
Set D to this experiment's absolute path. Follow the [Hepta cold
procedure](https://github.com/TrillionniumFoundation/Hepta/tree/13127fddfeb53bae9c595f2df8f5b1cc92237fd9/experiments/hia_release_replay#reproduction)
using W as WORK. Stop after producing SEED. Install the original test
dependencies plus z3-solver 4.15.4.0, lief 0.17.6 and unicorn 2.1.4 in
a private test environment. Select Clang 20 or newer for the ledger
suite. Use an LLVM 20.1.8 bin directory for LLVM_BIN.

~~~sh
set -eu
umask 077
export TMPDIR="$W"
cd "$W/source"
A=experiments/hia_portable_assembly
bash "$A/install.sh" "$SEED" "$W/build"
python3 -IB "$A/check.py" "$W/build/bin" "$LLVM_BIN" > "$W/check.json"
HEPTA_HIA_SLOT_STATUS_COLD_REPORT="$W/cold.json" \
HEPTA_HIA_SLOT_STATUS_EVIDENCE="$W/slot-evidence" \
  python3 -B -m unittest -v tests.test_hia_slot_result_native.SlotResultNativeTests \
  > "$W/slot.out" 2> "$W/slot.err"
HEPTA_HIA_SLOT_LEDGER_COLD_REPORT="$W/cold.json" \
HEPTA_HIA_SLOT_LEDGER_EVIDENCE="$W/ledger-evidence" \
  python3 -B -m unittest -v tests.test_hia_slot_ledger_native_integration.SlotLedgerNativeIntegrationTests \
  > "$W/ledger.out" 2> "$W/ledger.err"
python3 -IB "$D/portable_replay.py" "$W"
~~~

Raw run times and path-bound receipts vary. Keep the private reports
until the matching checks finish. Compare the observed installation
digests with the selected portable profile before interpreting a replay.
