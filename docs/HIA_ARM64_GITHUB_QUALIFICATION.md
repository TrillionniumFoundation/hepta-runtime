# Current-source ordinary MCP subjects on native GitHub ARM64

## Explicit current pair and historical source selection

The reusable `hia-arm64-retained-subjects.yml` workflow connects the existing
Linux ordinary-MCP exporter to the original macOS retained-subject consumer.
It always selects Runtime's exact event head. Its closed `source_profile`
input distinguishes two separate Hepta qualification domains:

| Profile | Exact source admission | Qualification boundary |
| --- | --- | --- |
| `legacy-78dc` (default) | `78dc7aff54ffa76d677ab5e316795b448fb1d78f` and the five original authority pins | Historical source domain; its result cannot qualify Runtime's current tracked release pair |
| `current-source-pair-v1` | The one explicitly reviewed `CURRENT_HEPTA_SOURCE`, the actual tracked `config/hia-source-pair.json` bytes and Git blob, and its separate Mac authority pin | A new source-pair qualification; requires its own source, cold, both producers, custody and native Mac terminal |

`hia-current-pair-arm64.yml` calls the original workflow with
`source_profile: current-source-pair-v1` and the existing `ubuntu_22_04: true`
selection. It runs for matching pull requests and pushes to `main`; it adds no
parallel current-profile run for a `fix/*` or `work/*` push. It adds no runner
type, device endpoint or manual dispatch entry. The original reusable
workflow's push, pull-request and dispatch triggers remain unchanged. Direct
events retain legacy Ubuntu 24.04, and the existing Ubuntu 22.04 caller retains
its legacy source default. All original job limits and stages remain intact.

The new current pair must qualify on that existing Ubuntu 22.04 producer lane
and its dependent Mac consumer. It does not repair or reinterpret the
separate Ubuntu 24.04 AppArmor refusals, nor inherit a result from either
legacy lane. The original Ubuntu 24.04 gates remain independently required.

The current profile does not discover or trust a moving branch. The selected
commit and exact manifest SHA are closed source constants. The manifest must
be the same owned, bounded ordinary file in the complete Runtime Git inventory,
name that selected Hepta commit, bind the actual identical catalog and keep
`production_activated=false`. Its bytes, size, mode and Git blob are checked.
The four unchanged Hepta authorities retain their original pins; the current
Mac consumer is pinned separately, without replacing the legacy authority.
Changing a tracked pair alone cannot silently admit a new source revision.

The exporter keeps its original six-source legacy set unchanged. A separate
closed current-pair set admits only the explicitly reviewed current commit;
the original complete-source checks still reject a different checkout. The
selected profile follows inspection, diagnostics, public original retention,
publication and native consumption. A current transfer cannot use a legacy run
identity or a consumer from another source. Public retention still excludes
the two outer supervisor requests carrying inherited private environments.

This source-only integration does not establish a producer, native, installed
release or performance result. Each profile must complete its own existing
source inspection, matching cold, both original 180/3 target owners, full
retention and original 90-second Mac terminal. Previous PASS, FAIL, cancelled
or UNKNOWN observations keep their original identities and meanings. The new
workflow does not cancel or replace any product, Worker, proof or device gate.

### Historical 78dc source review

The legacy profile reuses the reviewed producer/transfer/consumer orchestration
from Runtime `e319ade322f659d6315e155e841d15d88cc02501`. Its exporter previously
added the exact reviewed `647eb99e` and `78dc7aff` revisions to four admitted
main-source revisions. Those original six selections and their separate
qualification requirements remain intact.

Relative to its parent `647eb99e`, `78dc7aff` refreshes the two generated
self-host source-closure fields in `HIA_SELFHOST_LANGUAGE_COVERAGE.json` and
`HIA_SELFHOST_CORE_SUPPORT.json`. The five pinned Hepta authority files and
native compiler sources retain their bytes. The new complete source identity
still requires fresh qualification at every original boundary.

| Job | Actual work | Required evidence |
| --- | --- | --- |
| Linux producer, original Ubuntu 22.04 or 24.04 lane | Exact Runtime release build, source-only cold replay, ordinary MCP six-owner exporter | Both original producers publish all 22 objects, 868 cases per target, all original Worker terminals confirmed; current pair explicitly selects 22.04 |
| macOS consumer, `macos-15` | Observe ARM64 hardware/SDK, check identical sources, consume the original objects | Original external terminal within 90 seconds; unchanged native consumer passes all 11 macOS objects and 868 cases |

The Android objects in the bundle are producer outputs. This route contains no
Android device execution, installation or recovery job. Its native Mac outcome
also does not qualify the installed Worker, full target ABI, LAN deployment or
whole language. Closing those separate domains requires their own exact-source
execution receipts.

The producer builds `hepta-runtime` with `cargo build --locked --release
--all-features --bin hepta-runtime` and uses only the resulting
`target/release/hepta-runtime`. The existing release profile in `Cargo.toml`
selects optimization level 3, LTO and one code generation unit. The workflow
retains the build log and actual binary SHA-256; the exporter receives that
same expected digest and checks the actual executable bytes. This profile
selection keeps all 22 subjects, three MCP lanes, both original 180/3 target
owners and the 868 cases per target. It establishes no performance or native
execution result until that exact source pair completes the original gates.
Earlier debug-binary failures retain their own source and binary identities.

### Task-owned Python for producer imports

After the original release build, the Linux job prepares a protected private
copy of the selected standalone Python prefix with
`deploy/prepare_hia_private_python.py --derive-timestamp-pyc`. The complete copy,
permitted loader derivation, optional timestamp-cache derivation and original
probes share the preparer's fixed 120-second deadline. Its original prefix
controls and complete timestamp-cache controls run first. The cold replay and
ordinary MCP exporter then use the exact `selected_executable` in the successful
preparation receipt. Their children and Worker selections retain that same
`sys.executable`; preparation failure prevents both product gates.

Only existing stale, mapped timestamp caches in the task copy may be rebuilt
from the bound source bytes at their recorded optimization levels. The shared
setup-python prefix and its cache files remain untouched. Hepta and Runtime
source trees receive no import cache. Their full source checks and each checked
business call remain inside their original gate boundaries. The original and
derived cache bodies, compiler request/receipt/raw streams, complete inventories,
loader bytes and prefix probes are retained by the always-upload evidence step.
The preparation report records its complete elapsed time; it is additional
preparation cost, not an excluded part of a claimed end-to-end speedup.

The original `a888a961` run
[51182056641](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/51182056641)
remains a producer failure: its first target completed nine fixtures before the
180-second owner expired, and its Mac consumer did not execute. Repeated Worker
startup cost motivates this explicit interpreter preparation, but the retained
RPC timings alone do not establish that stale Python caches caused that failure.
This successor must independently finish both original 180/3 producer owners,
all 22 subjects, complete Worker custody and the original native consumer. The
three-lane schedule, 60,000 ms fixture context, 120-second/1 GiB Worker limits,
60-minute Linux job and every existing source/refusal control are unchanged.

### Indexed original business snapshots

The public-capture collector has a separate explicit `--business-originals`
selection, enabled by this workflow after the original target owners finish.
It copies the original import, Core-admission and emission directories for all
eleven fixtures per target. The existing target capture, three original lane
captures and complete owner index select exactly 33 business owners per target.
The copied files include each original Worker stdin, process request, owner
record, terminal observation, binding, stream-capture record and both complete
streams. The original three-call fixture record is retained as well. These are
existing producer snapshots; the collector neither rebuilds an input from Core
nor dispatches another Worker.

Every copied process request must have the original command, owner nonce,
request digest and 120-second/1-GiB Worker limits. Its environment is closed to
`LC_ALL=C.UTF-8` and the original `HIA_TRANSPORT_ARGUMENTS_SHA256`. Unknown
fields, additional environment values, missing originals, path substitutions,
links, changed bytes, incomplete streams and excess sizes fail closed. All
copies use the existing owned ordinary-file descriptor checks and exclusive
destination creation. The selected files share the original 512-MiB archive
limit; each business file keeps the producer's 512-KiB capture bound. A
successful export requires both the original public-capture checks and this
additional snapshot retention. Partial source controls cannot grant product
or target-execution qualification.

The collector's default remains the earlier public-capture mode, with every
original control unchanged. The original 180+3 target owners, 22 object outputs,
868 fixture cases per target, three lanes, 60,000-ms contexts, Hepta `78dc7aff`
selection, private-Python preparation and native-consumer gates are unchanged.
The existing always-upload path already includes the selected new files under
`hia-arm-original-captures`.

The two outer `owner-receipt.json.request.json` files contain the full inherited
supervisor environment. They remain private exclusions: this public collector
does not read, redact, reconstruct or upload them. Their existing digest in the
original owner receipt remains a reference, not retained original bytes. No
cross-run private custody route is established for those files. Non-business
Worker logs and physical exit-witness files are also outside this selected
snapshot claim. Historical Runtime `87be980b` archives are unchanged: their
selected stdout/stderr already survive in original protocol captures, while
66 process-request snapshots and 22 Core-admission stdin files were absent
from the uploaded whitelist. This successor needs its own original run before
those 88 missing public originals can be claimed retained.

### Explicit disposable observation profile

The ARM producer and audited ordinary-native workflow now explicitly pass
`--disposable-observation-pool`. Both Python command-line defaults remain off.
The common `tests/hia_ssh_observation_profile.py` adapter admits only this
qualification's already running disposable agent, original public host key and
exact `ssh://<non-root-user>@127.0.0.1:<high-port>` target. Existing-dev and
private-local SSH selections refuse this option. No account SSH configuration,
launch command or Runtime host target is rewritten by this adapter.

The profile authorizes the existing bounded cached-authentication policy for
job status/read observations only. It does not select the file observation
pool. Each Runtime process, including each of the three producer lanes and
each restart, owns a new private control root and its own masters. The existing
owner retains agent-key and file checks, exact child/socket identity, activity
leases, cancellation fences, page checks, final observations and shutdown
reaping. A lost or changed owner does not fall back to another connection.
For the newly admitted URI form, actual OpenSSH `-G` output must preserve the
original user, `127.0.0.1` hostname and exact decimal port without HostKeyAlias.
The previous literal-alias profile domain is unchanged.

The shared adapter's raw bytes are checked against the selected Runtime Git
tree. Profile inputs are checked again before each new or restarted MCP
process and at final readback. The original producer request digest includes
the complete selected profile binding. Public profile/config/known-host bytes
and original target qualification requests are retained as separate Linux
diagnostics; no private key or agent/control socket is included. Cleanup
removes only an unchanged empty task-owned socket parent. Unknown entries or
failed Runtime cleanup remain evidence and prevent PASS.

The ordinary helper also writes `checked-call-timings.jsonl`: each checked
business call records the unchanged pre-source check, actual transport call
and unchanged post-source check as separate monotonic durations. Exceptions
retain their original stage and control flow. Neither source guard is cached,
skipped or deducted from an original gate. This diagnostic does not attribute
transport time to an individual SSH phase. Prior 180-second and 60-minute
failures remain failures; these source changes establish no latency benefit
until their own exact-source qualification finishes. All original workload,
event, page, owner and orchestration budgets above remain unchanged.

GitHub's [standard runner documentation](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
identifies `macos-15` as ARM64. The job independently requires observed
`uname -m == arm64`, native Python `platform.machine() == arm64`,
`hw.optional.arm64 == 1`, and runner OS/architecture metadata. The existing
Apple SDK path and version are observed; its full tree is not claimed hashed.

### Original observation custody

The public capture retainer accepts the explicitly selected observation binding
as an optional, closed field in the original producer request. Its original
request bytes remain unchanged. The binding's source pin, non-root loopback
target, bounded directory/socket/file metadata and exact public path relations
are checked before copying. Unknown nested fields, private environment maps,
foreign source pins and malformed metadata are refused. The complete original
target capture and exporter report must carry the identical binding, and each
indexed Worker must retain that same SSH destination. Custody does not reopen
private SSH inputs or a socket already removed by the original cleanup.

This fixes the retention failure in the original Runtime `d4058e54` run
[51137837004](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/51137837004):
both target producers published their 22 objects, but the previous closed
request schema rejected the newly added `observation_ssh` field in both public
requests. The original run retained 33 files and no indexed Worker files, so
its subsequent native consumer correctly did not run. The original failure is
preserved. The successor must complete its own unchanged producer, full
retention and native consumer gates; accepting the original request metadata
alone does not requalify that failed run.

### Independent Ubuntu 22.04 producer and Mac consumer

The same workflow body accepts a closed `ubuntu_22_04` boolean for the
existing independent source-pair caller and explicit current-pair caller.
Direct events retain Ubuntu 24.04. Each reused
call has one producer; its Mac job depends only on that producer and consumes
only its published artifact ID in the same run. No producer matrix or unrelated
Ubuntu 24.04 dependency delays the 22.04 call's Mac consumer. All original
source, cold, binary, 22-subject, 868-case, 180/3 and 90-second controls remain.
The Linux evidence records the exact Ubuntu version, image and kernel, with the
matching Jammy or Noble LLVM 20 source and unchanged required signing key.
These platform results remain independent and do not transfer qualification.

## Original sources and budgets

The wrapper pins the reviewed exporter, support drivers, cold replay, Linux
process owner, retained reader, Mac consumer and capture implementation. The
exporter's bounded progress observations are a source change; its workload,
acceptance rules and original owner budgets remain unchanged. Both full Git
trees are compared with every
tracked blob and mode before and after the route. Catalog bytes must match.
Untracked source/import files are rejected. Only Git metadata and Runtime's
normal `target` directory are excluded. An `assume-unchanged` flag cannot hide
a changed source file. The original consumer also reconstructs the complete
Hepta tree within its own qualification.

The reused exporter scheduling initializes the shared store in the first
Session, then keeps each lane's own discovery and profile responses. A failed
first Session prevents replacement initialization. Three lanes claim the
eleven original fixtures exactly once from a locked queue; each fixture's
entire ordinary MCP chain remains in its claiming lane and final subject rows
retain their fixed order. These scheduling controls do not reduce the fixture
inventory, share a business Worker, or extend an original deadline.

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
the original exporter returns, including failure, and reads at most 17 fixed
files of at most 1 MiB each. Empty original streams are retained. Missing,
oversized, changed or nonordinary files are recorded as unavailable; they are
never replaced with partial output or read again. Private SSH/controller state,
configuration files and supervisor request environments are outside this list.
The new destination is disjoint from the original output, and retained bytes
keep their original hashes. `OBSERVATIONS_RETAINED` grants no producer or device
qualification and does not restart or signal any process.

Each target's additional `progress.jsonl` records at most 128 events and
64 KiB. A lock serializes the three lanes; each bounded append is written
unbuffered to an owned, ordinary, single-link file. Only closed stage/target
names, the lane index, a constrained fixture identifier and monotonic elapsed
time are recorded. Source text, call parameters, results, private paths and
request environments are excluded. The final `target_complete` event is
diagnostic only and cannot replace the original owner, Worker terminals or
portable-subject consumer.

The diagnostic report also projects each retained progress file into its last
observed target event and last observed event per lane, including the original
fixture identifier, sequence and monotonic elapsed time. It binds the summary
to the same single read's complete bytes and hash. Schema, target, closed fields,
contiguous sequence numbers, monotonic integer clocks and the original byte/event
bounds are checked. An interrupted final append leaves an explicit byte boundary
and trailing-byte count; a malformed complete record leaves the summary invalid
while the untouched original remains available. Missing and empty logs remain
distinct. These observations do not identify which future operation was running,
and their elapsed clock does not replace the original process owner's clock.

The first workflow run at Runtime `30e6f0f1c6c49c1aa311a12eaa8dbaa09835404e`
([run 50561927902](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50561927902))
completed the source checks, build and cold replay, then retained `HOLD` when
the first original producer owner did not succeed. Its Mac job was skipped.
That run's artifact contained only the top-level export failure, so it does
not establish whether the owner hit its deadline, a child failed, or cleanup
was refused. The additional custody step closes that diagnostic omission for
future original runs; the failed run remains a failed run.

The later Runtime `20bc44abc8402470189c71130c65c74b4d5ddbb5`
[run 50666514964](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/50666514964)
retained the actual failing owner: the first macOS-target producer reached
`QUALIFICATION_TIMEOUT` at its unchanged 180-second bound, returned -9 and
completed cleanup in 53,396,924 ns. Its original streams were empty. The
Android producer had not started, and no target-device instruction executed.
The new bounded progress file identifies the stage of a future failure; it
does not revise that original outcome or establish that the timeout is fixed.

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
reads without retries and source/run mismatch. Progress controls verify
parallel ordering, closed fields, the byte/event bounds and refusal of
unexpected-length files. They emit no ARM objects and
establish no device PASS.
Both real jobs must still reach their own successful original terminals.
