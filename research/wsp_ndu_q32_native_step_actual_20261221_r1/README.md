# NDU Q32 native step — completed finite-workload qualification

This directory publishes the fixed HIA source, original 496-case workload, exact integer expectations and saved-result qualification source for one completed event. See [the Chinese result report](REPORT_ZH.md), [aggregate](AGGREGATE.json), and [immutable original receipt pins](ORIGINAL_RECEIPT_PINS.json).

The historical preparation documents remain unchanged. Their `compiled=false` and `native_executed=false` fields describe preparation time, not the later completed event.

## Result and scope

All four saved roles match 488 returned integer words and 8 traps. Actual native execution comprises two normal processes with 488 measured calls each plus sixteen abort processes. Two VM processes each evaluate all 496 cases. Baseline and candidate are the same artifact; outcome is unchanged. There is no model forward, training, parameter edit, speedup result or production adoption.

Core admission and same-implementation encoding checks report proved in their limited declared domains. Independent supplied-ELF refinement reports unsupported because `int.shr.checked` is outside that checker profile. Finite functional success must not be called all-input native proof.

## Reproduction layers

- `source/prepare.py` contains the original pure Python source/workload generator; it writes relative to its own parent directory, rejects conflicting files and does not compile or execute HIA.
- `ndu_q32_step.hia.json` is the original readable source. `ndu_q32_step.canonical.json` contains the exact canonical bytes bound by the build receipt.
- `WORKLOAD.json` and `ORACLE_EXPECTED.json` preserve the independent integer expectations. `WORKLOAD_WIRE.json` is the frozen, semantics-preserving transport projection.
- `source/qualify_measurements.py` is the original saved-output check. With the private retained measurements it accepts explicit workload/wire/context/native/Core identity arguments and writes a new output; it does not execute Core, native code or a model.
- Repeating an actual build/evaluation requires a separately admitted event on the pinned official HIA backend. This publication neither repeats that execution nor contains a complete compiler installation.

Use an integer-preserving JSON implementation for the workload and measurements. Many words exceed JavaScript's exact-number range.

## Cost and evidence

The total experiment CPU and wall cost are unknown. Per-call native timing includes FFI overhead. The oracle-check internal CPU is nested within its owner's child CPU. The global service ledger is only partially retained and contains unrelated historical records; it is not an event-specific total. The detailed report records the original prefix-size discrepancy explicitly.

All public files are included in `PUBLIC_MANIFEST.json`; `LIBRARY_INDEX.json` identifies the complete retained private evidence package. Private raw host/process receipts, measurement internals, native binaries and the global historical ledger are intentionally absent from this public directory.
