# Native HIA slot status comparison

The Rust handler for `hia_slot_status` exists and is read-only. The retained
native source registry covers 39 of the 138 Rust tool declarations at
[Runtime 0d16ac6](https://github.com/TrillionniumFoundation/hepta-runtime/commit/0d16ac6684deffd6340f24a3d7de3067c58bc88d).
It predates two names, `hia_slot_status` and `process_retire_unobserved`.
A separate set of 13 HIA slot modules exists outside that registration.
This experiment inspects those modules and tests reuse of the existing
[Hepta b02a624](https://github.com/TrillionniumFoundation/Hepta/commit/b02a624f1e3d387968b826433644f0ba6c47061b)
components against the current catalog.

## Findings

The [compilation inventory](modules.json) records the 13 original Runtime
modules and the current Hepta result program separately. The stock CLI
built 10 of the 13 Runtime modules. The ordinary wide compiler built 11.
The explicit HBR1 profile covers the other two. Both HIA selectors agreed
on all the framed bytes. Every flat image matched its ELF object's text,
and GNU ld linked all objects with unresolved symbols forbidden.

| Runtime component | Reason for the additional profile | Profile |
| --- | --- | --- |
| Output schema | 176 functions, 2,259 blocks and 8,859 operations exceed the stock limits of 128, 1,536 and 8,192 | Wide ordinary |
| Input schema | Mutual calls | HBR1 |
| SDK request | Mutual calls | HBR1 |

For each HBR1 source the stock, wide and budgeted commands rejected both
unframed forms. Stock and wide also rejected the tagged forms. HBR1 meters
stack use. It does not prove termination. The complete compiler controls
and behavior observations reproduced the original reference JSON files.

The [native observations](observations.json) identify a second issue.
The retired result program and both retired schemas accept the catalog
beginning `96718468`. The two repositories now publish the same catalog
beginning `e2f7a237`. The Runtime result rejects that current identity
with `E_HIA_SLOT_RESULT_INPUT`. Its input and output validators each
return 4294967293 on a different catalog selection. Both directions
are checked. The independent Hepta result program changes exactly eight
u64 constant values in function `f23`. The experiment uses the complete
current Hepta schemas, since additional fields and rules also changed.

The SDK projections preserve the exact argument span and select private
tool ordinal 15 for slot status. Their schema ordinal is 12. An unknown
name receives ordinal zero. Each matching input schema accepts the valid
request and diagnoses a missing request key with -32602. Each matching
output schema accepts the corresponding result envelope and rejects an
authority marker changed to true.

The ledger runs on a private SQLite fixture. Three real opcode-2 receipts
cover an absent slot, a present generation zero and a leased maximum u64
generation. Each current native result matches the hosted reference, with
the original ledger receipt digest. Twelve negative controls check field,
range, target, context, authority, receipt and identity diagnostics. The
fixture checks for unchanged domain rows after observation.

## Reproduce

Use Linux x86-64, Python 3.12 with the Hepta test dependencies, GNU binutils,
and clean source trees at the commits above. The recorded linker was GNU
ld 2.44. Linked hashes may vary by toolchain. Use an independently reviewed
executable seed with SHA-256
`763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60`.
The [Hepta seed procedure](https://github.com/TrillionniumFoundation/Hepta/blob/b02a624f1e3d387968b826433644f0ba6c47061b/experiments/hia_release_replay/README.md)
describes how to obtain one. Set HEPTA, RUNTIME and SEED to absolute paths.
Start in this experiment directory with optional HEPTA_HIA_ selections unset.

~~~sh
set -eu
umask 077
D="$HEPTA/experiments/hia_wide_direct"
W=$(mktemp -d)
bash "$D/native.sh" "$HEPTA" "$SEED" "$W/direct"
python3 -IB "$D/controls.py" "$HEPTA" "$W/direct/bounded3" "$W/controls"
python3 -IB "$D/behavior.py" "$HEPTA" "$W/direct/bounded3" "$W/behavior"
cmp "$D/controls.json" "$W/controls/controls.json"
cmp "$D/behavior.json" "$W/behavior/behavior.json"
python3 -IB wide_slot.py --runtime-root "$RUNTIME" --hepta-root "$HEPTA" \
  --commands "$W/direct" > "$W/modules.json"
python3 -IB compare_slot.py --runtime-root "$RUNTIME" --hepta-root "$HEPTA" \
  --commands "$W/direct" > "$W/observations.json"
cmp modules.json "$W/modules.json"
cmp observations.json "$W/observations.json"
(cd "$HEPTA" && python3 -B -m unittest \
  tests.test_hia_slot_result_catalog \
  tests.test_hia_slot_result_native.SlotResultSourceTests \
  tests.test_hia_agent_slot_status.SlotStatusSourceTests)
~~~

The original 49 source and hosted tests passed. The two experiment scripts
use development builds in temporary directories. Python supplies fixture
data, selects the local ledger test helper, frames the result envelope and
compares responses. The HIA components perform native schema checks,
SDK projection, ledger decisions and result construction. No service,
production selector or native registry is updated. The complete Rust
transport, Worker journal, native gateway composition and installed service
still require separate qualification.

## Cold-selected Hepta helpers

A [separate observation](cold_observation.json) used a fresh Linux x86-64
checkout of Hepta b02a624 and passed the original 11 cold checks in 66.792
seconds under the 180-second limit. The original SlotResultNativeTests
passed twice, 20 cases per run. The selection disabled the hosted fallbacks
for the journal, slot ledger and result construction. Two fresh Worker
processes on the second run returned identical complete status bytes.
Their installation digests agree with the [isolated source pair](../hia_pair_observation/arm64_caller.json).
The result confers no adoption or execution authority.

This run exercises the current Hepta components. It does not replace
or register the 13 earlier Runtime modules. A separate development
container exceeded the original cold deadline.

To reproduce, use an absolute private directory W with the reviewed
checkout at W/source. Set D to the absolute path of this experiment.
Run on a host with the original Python dependencies and GNU binutils.
Keep the raw reports private. Fresh runs may have different timing,
path-dependent manifest hashes and Worker identifiers.

~~~sh
set -eu
umask 077
export TMPDIR="$W"
cd "$W/source"
python3 -B tools/replay_hia_selfhost_cold.py --output "$W/cold.json"
export HEPTA_HIA_SLOT_STATUS_COLD_REPORT="$W/cold.json"
case_name=tests.test_hia_slot_result_native.SlotResultNativeTests
python3 -B -m unittest -v "$case_name" > "$W/slot.out" 2> "$W/slot.err"
HEPTA_HIA_SLOT_STATUS_EVIDENCE="$W/rerun" \
  python3 -B -m unittest -v "$case_name" > "$W/slot2.out" 2> "$W/slot2.err"
python3 -IB "$D/cold_summary.py" "$W"
~~~

## State transitions and failure recovery

The [original ledger integration suite](ledger_observation.json)
used the same b02a624 source and cold report. Its first run passed
12 tests. The 13th test required an original multiversion test that
was skipped when Z3 was absent. The suite correctly treated the skip
as a failure. With z3-solver 4.15.4.0 installed in a private environment,
all 13 passed, including real process death before and after commit,
two concurrent database connections, request replay, retained leases,
rollback and an installed wheel. The read-only offline
[query experiment](../hia_slot_native_query/README.md) does not itself
provide any of those state transitions.

From the same clean checkout and W, run in a subshell with the original
test dependencies, Linux memfd support and Clang 20 or later.

~~~sh
(
  unset HEPTA_HIA_SLOT_STATUS_COLD_REPORT HEPTA_HIA_SLOT_STATUS_EVIDENCE
  export HEPTA_HIA_SLOT_LEDGER_COLD_REPORT="$W/cold.json"
  export HEPTA_HIA_SLOT_LEDGER_EVIDENCE="$W/ledger-evidence"
  python3 -B -m unittest -v tests.test_hia_slot_ledger_native_integration.SlotLedgerNativeIntegrationTests
)
~~~
