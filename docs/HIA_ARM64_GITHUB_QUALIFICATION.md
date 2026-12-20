# Current-source ordinary MCP subjects on native GitHub ARM64

## Current source selection

The additional `hia-arm64-retained-subjects.yml` workflow connects the existing
Linux ordinary-MCP exporter to the unchanged macOS retained-subject consumer.
It selects Runtime's exact event head and Hepta
`f5c5a5ee09427177ce5bd72d69e9abfaba23f2ce`. It runs on a branch named
`qualification/hia-arm64-*`, a matching pull request, or an explicit dispatch.
It does not cancel or replace existing product, Worker, proof or device gates.

| Job | Actual work | Required evidence |
| --- | --- | --- |
| Linux producer, `ubuntu-24.04` | Exact Runtime build, source-only cold replay, ordinary MCP six-owner exporter | Both original producers publish all 22 objects, 868 cases per target, all original Worker terminals confirmed |
| macOS consumer, `macos-15` | Observe ARM64 hardware/SDK, check identical sources, consume the original objects | Original external terminal within 90 seconds; unchanged native consumer passes all 11 macOS objects and 868 cases |

GitHub's [standard runner documentation](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
identifies `macos-15` as ARM64. The job independently requires observed
`uname -m == arm64`, native Python `platform.machine() == arm64`,
`hw.optional.arm64 == 1`, and runner OS/architecture metadata. The existing
Apple SDK path and version are observed; its full tree is not claimed hashed.

## Original sources and budgets

The wrapper pins the original exporter, support drivers, cold replay, Linux
process owner, retained reader, Mac consumer and capture implementation. None
is changed by this workflow. Both full Git trees are compared with every
tracked blob and mode before and after the route. Catalog bytes must match.
Untracked source/import files are rejected. Only Git metadata and Runtime's
normal `target` directory are excluded. An `assume-unchanged` flag cannot hide
a changed source file. The original consumer also reconstructs the complete
Hepta tree within its own qualification.

| Boundary | Unchanged limit |
| --- | --- |
| Cold qualification | 180 seconds plus 3-second cleanup |
| Each complete target producer | 180 seconds plus 3-second cleanup |
| Producer scheduling | Three disjoint ordinary MCP lanes per target |
| Fixture context / Worker | 60,000 ms / 120 seconds and 1 GiB |
| Native retained consumer | Original whole 90 seconds and external original 90-second terminal |

The existing component setup/query limits also remain unchanged. The Linux
60-minute and macOS 15-minute orchestration limits do not replace these gates.

Mac execution uses the same-source `hepta.clang_capture.run_bounded` with
`timeout=90` and an absolute deadline fixed before launch. Its original Darwin
guardian supplies the actual process return and bounded raw streams. Late or
nonzero returns and capture/cleanup refusal prevent PASS. The consumer is
launched once; no Linux `run_owned` receipt is manufactured on Darwin. Failure
cleanup can finish later and cannot provide a qualifying terminal. Detached
descendant containment is not claimed.

## Current-run artifact custody

Download selects only the producing job's immutable artifact ID. Its separate
job output pins `transfer.json` by SHA256. That manifest binds repository,
run ID, run attempt, source pair, Runtime binary digest, original cold/export
reports and every transported file's exact bytes/hash. The upload action's
archive digest is retained as platform metadata; independent file checks
enforce the content binding. The portable directory remains the original
strict consumer inventory, with transport metadata outside it. Private SSH
state, controller directories and supervisor environment requests are excluded.

Another run or attempt's artifact is rejected even when its bytes match.
Re-running only a consumer cannot inherit its previous attempt's producer
qualification; a fresh complete workflow is required. Missing/changed/extra
files fail admission and the full transfer is rechecked after native execution.

The `hia-arm-subjects-<run>-<attempt>` artifact contains the portable bundle,
original producer/cold reports, source snapshots and transport manifest.
`hia-arm-linux-evidence-<run>-<attempt>` retains preparation/build/cold/export
diagnostics. `hia-arm-mac-evidence-<run>-<attempt>` retains `terminal.json`,
hardware/SDK facts, original consumer stdout/stderr, source snapshots and
manifest, retained objects, observer sources/executable, original summary and
raw pre/post loaded-code/mapping/call observations.

The Linux diagnostic artifact also retains the original producer return,
owner receipt, producer stdout/stderr, supervisor stderr and installation
stdout/stderr for the fixed `macos` and `android` targets. Collection runs after
the original exporter returns, including failure, and reads at most 15 fixed
files of at most 1 MiB each. Empty original streams are retained. Missing,
oversized, changed or nonordinary files are recorded as unavailable; they are
never replaced with partial output or read again. Private SSH/controller state,
configuration files and supervisor request environments are outside this list.
The new destination is disjoint from the original output, and retained bytes
keep their original hashes. `OBSERVATIONS_RETAINED` grants no producer or device
qualification and does not restart or signal any process.

The first workflow run at Runtime `30e6f0f1c6c49c1aa311a12eaa8dbaa09835404e`
([run 50561927902](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50561927902))
completed the source checks, build and cold replay, then retained `HOLD` when
the first original producer owner did not succeed. Its Mac job was skipped.
That run's artifact contained only the top-level export failure, so it does
not establish whether the owner hit its deadline, a child failed, or cleanup
was refused. The additional custody step closes that diagnostic omission for
future original runs; the failed run remains a failed run.

Native PASS covers this source/run's scalar objects: complete final Mach-O
text equality, loaded bytes before/after calls, actual RX mapping permissions,
expected results and observed integer ABI registers for all 868 cases. It does
not qualify user Mac installation/recovery, the native Worker sealed entry,
journal/result custody, Android execution, whole-language/ABI proofs or
production deployment. Those scopes remain explicitly false.

## Source controls

```sh
python -I -B tests/test_hia_arm64_subject_export.py -v
python -I -B tests/test_hia_arm64_github_qualification.py -v
```

The new standard-library tests use temporary Git repositories and deliberately
synthetic metadata for source/file/run identity, changed limits or workload,
missing terminals, absolute deadline, late/nonzero returns and exact failure
stream retention. Additional diagnostic controls check closed file selection,
unchanged source bytes, missing or oversized originals, unsafe links, changed
reads without retries and source/run mismatch. They emit no ARM objects and
establish no device PASS.
Both real jobs must still reach their own successful original terminals.
