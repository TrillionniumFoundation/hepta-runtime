# Ordinary MCP export of the portable ARM64 subjects

`tests/hia_arm64_subject_export.py` supplies the missing producer side of
Hepta's `hepta.hia.arm64-six-owner-platform-subjects.v1` contract. It produces
the fixed eleven programs for each of `arm64-apple-macos13` and
`aarch64-linux-android`, through the actual Runtime stdio MCP router and
configured same-host SSH workers. The portable workload remains 868 cases
per target. No target instruction is executed by this exporter.

This is a separate qualification path. It does not replace or relax the
existing native-helper, six-owner, complete-pipeline, scalar-call, Worker,
proof or device gates. The existing identity-only six-owner capture helper
is unchanged. Its `identity` export restriction cannot qualify these eleven
portable functions, so the new producer submits the actual fixture programs
and finishes with the original strict `RetainedScalarSubjects` consumer.

## Current source selection

The selected Core commit, catalog and default installation identities are
recorded in [the source-pair manifest](../config/hia-source-pair.json).
The [ARM workflow](../.github/workflows/hia-arm64-retained-subjects.yml) and
[qualification driver](../tests/hia_arm64_github_qualification.py) must agree
with that manifest. The Runtime half is the exact candidate commit recorded
by the run. The common, audited and explicit product routes use the same
[current source-pair contract](HIA_SOURCE_PAIR_INTEGRATION.md).
The actual Runtime dependency bytes, complete catalogs and both source
inventories are checked before the original producer starts. A fresh matching
cold, both original target producers and the retained-subject device consumer
must qualify that recorded pair. Earlier rows and observations below retain
their own source identities.

## Previous producer observations

The original ARM producer attempts for Runtime
`20d53862ccc10effe84612f248a9514c752c30e2` and Hepta
`1c85f6154f774ded300f8bdedad584b4d26944ae` did not complete within
the original 180-second qualification budget. They did not publish a
qualified complete portable bundle; the associated Mac and Android
consumers remain unqualified for that original attempt. Every subsequent
pairing requires its own fresh producer and consumer qualification. Each target producer retains
its 180-second qualification and 3-second cleanup budgets. The complete
inventory remains 22 subjects in total (11 for each target), with 868 cases
per target, and the original consumer controls are unchanged. No earlier
qualification transfers to this pair.

## Explicit job-observation transport

The exporter defaults to `--observation-transport direct`. The ARM workflow
explicitly selects `bounded-job-pool` for its owned disposable loopback SSH
fixture. This selects the Runtime's existing bounded authentication profile
for job status and output observations; it does not select the separate file
observation pool. The existing-development environment retains its direct
transport and rejects this disposable-only selection.

The private profile, alias configuration, copied original public host key and
fixed direct SSH argument wrapper are bound into the original target request.
Each initial or recovery Runtime open, target completion and final cleanup
rechecks their actual bytes and custody, together with the original agent and
socket-directory identity. Both direct job launches and pooled observations
use the same explicit loopback endpoint, host key and agent. No global SSH
configuration is changed by this selection.

Each of the three Runtime lanes still owns its own pool. Pool shutdown must
complete before the original target capture can succeed; the outer exporter
removes only its original empty socket parent. A changed or nonempty parent is
retained and the export remains `HOLD`. The 180-second qualification and
3-second cleanup budgets, all 22 subjects (11 per target), 868 cases per target,
all six owners and original consumer checks remain unchanged. Source controls
for this selection are not evidence that a complete ARM producer has passed.

## Frozen inputs and actual entry points

The operator explicitly selects one of these complete Hepta revisions:

| Source revision | Selection |
| --- | --- |
| `e271a4c6190bb50e8fc072303a56ba2090f61fbc` | Original retained producer pairing |
| `3ddbff7718f24c51c1a7e6d506d8ba01b6b6880f` | Previously reviewed pairing; retains its own qualification requirements |
| `6062ee0fff7d8d53db0021c006360c89d2f9debc` | Previously reviewed pairing described below |
| `2d69147fba56a459417a461ac4fb9e2bdcd40bf3` | Retained source pairing with its own export requirements |
| `e3ff51605c1bb3cdfce11f734d9b73096b1fa20b` | Retained source pairing with its own export requirements |
| `efbeb39027b18b8ac28270306b69e5f94f89b881` | Retained integrated pairing with its own qualification |
| `f066ca67032d79335116abbe2d049a420a5e37f8` | Retained integrated pairing with its own qualification |
| `7404591ae8cbc57ea5bbdc1e36bd3aca1ff4a631` | Retained integrated pairing with its own qualification |
| `33b52a51611db690e2693d859ec829313391d093` | Retained integrated pairing with its own qualification |
| `8ca044b89c74940a01f1d90cbb596bc2f302e01b` | Retained integrated pairing with its own qualification |
| `4d0d1523979203aec9e073302ca46d5bcdb7c10b` | Retained integrated pairing with its own qualification |
| `6d57bde0b8b8346b124e2650b9cf210205c973f1` | Retained integrated pairing with its own qualification |
| `d7618dafbc7d1b4e132bc8c53f0c44967fd70195` | Retained integrated pairing with its own qualification |
| `1c85f6154f774ded300f8bdedad584b4d26944ae` | Retained previous pairing; original 180-second producer attempts did not qualify the complete export |
| `7f157455a5de6775fee9a9decb638f284bc83958` | Retained source; qualifications remain tied to their original Runtime and host |
| `a9f94bafdc63e455cbf3b521e4bfc84aaa417e0c` | Retained source; qualifications remain tied to their original Runtime and host |
| `4b1ab3c564d0c381e039f569f9769f1a9d11a879` | Retained source; qualifications remain tied to their original Runtime and host |
| `82624c4070a947982595e49b49d1a428675f6dd0` | Retained source pairing; its original export and consumer results remain independent |
| `cd85c33a962808363a094ab2e7e6b353e2db8b6d` | Reviewed source selection, requiring its own complete export |
| `03cb33b5ed079fc55fe0238a878557bfc2c5793f` | Reviewed source selection, requiring its own complete export |
| `b0a7ad3ff2c01f1f68e4b03461c470bca355343b` | Current active pairing, requiring a fresh complete export |

Branch names, abbreviated revisions and other commits are rejected before
producer setup. The selected revision is propagated from the parent request
to each target producer and checked against the complete source tree before
and after execution. Adding a selection does not transfer an earlier run's
qualification: each source pairing requires its own cold, installation,
original MCP owners and complete portable bundle.

### Review of the 6062 source pairing

The complete Git comparison against `3ddbff7718f24c51c1a7e6d506d8ba01b6b6880f`
has exactly these eight changed paths:

| Changed paths | Effect on the ARM pairing |
| --- | --- |
| `.github/workflows/hia-formal.yml` | Adds the counted VM observation source controls to the original formal workflow |
| `docs/HIA_SELFHOST_CORE_SUPPORT.json` | Refreshes the workflow digest in the generated support contract; changes installed Worker source identity |
| `docs/HIA_COUNTED_CALL_CFG_CONTROL.md`, `formal/README.md` | Documents the counted control and finite original-VM evidence boundaries |
| `tests/test_hia_counted_call_cfg.py`, `tests/test_hia_counted_vm_observation.py` | Tests the counted control and original-VM observation binding |
| `tools/hia_counted_vm_observation.py`, `tools/qualify_hia_counted_call_cfg.py` | Adds source-bound finite VM observations and kernel-checked `Execution` tick witnesses; retains the negative controls |

The old tree is `47e7db19f547755b8a4ac9413a30477055983c45` with 4,057 tracked
files and 119,792,681 source bytes. The new tree is
`13bba87c65d5ec38115f9d9afc642af8f50f9b26` with 4,059 tracked files and
119,839,176 source bytes. These denominators describe the complete trees,
not the portable bundle inventory. The new checkout was independently read
and compared with every tracked Git blob and mode.

All 283 package Python files, the six `OWNER_SOURCES` HIA inputs, all 16 Lean
model files, and the ARM producer, object/proof checker, retained-subject
reader, fixture and device-observer sources retain their bytes and modes.
The scalar semantics, machine-proof acceptance rules, object/final-image
binding, target ABI and observation requirements therefore have no source
change in this interval. Source equality does not establish a new native
execution or a whole-backend refinement proof.

The support contract is one of the actual `DISCOVERY_FILES`, so the source
map yields a new `worker_sha256` even though the package snapshot and catalog
are unchanged:

| Installation authority | 3ddb | 6062 |
| --- | --- | --- |
| `worker_sha256` | `5f67f9f7e0ea7477968152f3c84192952c28a1eb17f80efa68e947cdf3101442` | `cbe52992d019ced921fd4791fb30c644533aeca338d74528d6f4e4fd07e5da68` |
| `catalog_sha256` | `6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18` | Same |
| `source_snapshot_sha256` | `6991ba10efa16a82ebd96c4458460f534ac5edaf4b211518d3af16d0c71524f9` | Same |

These are recomputed source identities, not retained installation receipts.
The hosted producer's backend identity also includes `worker_source_sha256`;
it must come from the new actual selected installation and six owner
selections. `admit_cold_compiler` compares the complete support/source map,
so a 3ddb cold report cannot qualify 6062. A new source-matched cold replay,
owner preparations, installation query, both original 180/3 MCP producers
and the unchanged 22-subject consumer remain required. Reusing an unchanged
compiler or object byte hash alone does not satisfy those stages.

Adding this pairing selects no machine-proof profile. Any new machine-proof
claim still needs the original explicit proof path and exact object subject.
Each physical target still needs its own same-source consumer run, final
link/load bytes and permissions, caller ABI observations and installation/
restoration evidence. All earlier reports keep their original source and
scope; this selection transfers none of their qualification claims.

The operator must also provide the complete reviewed Runtime commit containing
this driver, the SHA256 of the
actual Runtime executable, and the SHA256 of the original matching-source
cold report. The selected source files, public helper code and complete
Hepta tree are checked against their actual Git blobs. A clean Git status
alone cannot hide modified files marked assume-unchanged or skip-worktree.

The original `admit_cold_compiler` reads the current cold export, its nested
qualification, original B3, support contract and source map. The existing
three preparation helpers build the lowerer/container, Core owner and
JSON/packet owners in their existing stages. Every selected image, manifest,
source and public build receipt is checked before and after production. All
six owners must share the original matching-cold compiler identity.

The Worker CLI is used only for the original installation identity query.
The existing public builders separately prepare the host components. Each
subject uses ordinary MCP:

1. `hia_describe` and `hia_read` discover the exact selected installation and
   Core-only ARM object profiles. The catalog is checked against Runtime's
   actual `tools/list` and selected source.
2. `hia_artifact` retains the exact portable fixture bytes and workload;
   `hia_context` freezes its original objective and budget.
3. `hia_candidate` imports the raw Core JSON through the selected six owners.
4. `hia_verify` requests only `core_admission` on that original candidate.
5. `hia_emit` requests an `object`, canonical lowering, the selected backend
   and the actual Core admission receipt.
6. `hia_read` returns the original source, canonical candidate, import
   diagnostics, Core receipt, build receipt and object bytes. No local object
   emitter supplies or repairs an output.

Three independent MCP streams claim each fixture once from a locked queue.
Each stream finishes that fixture's complete chain before claiming another. Their
request-key namespaces and controller state directories differ, while their
frozen Worker profile is identical within a target. Each lane retains its
original Runtime configuration; only `state_dir` differs from the target's
base configuration. The remote owner directory, Worker state, six selected
owners and resource limits stay unchanged. Runtime exclusively locks its
controller directory, so parallel processes cannot share that directory.
The first successful Session construction initializes the shared SQLite and
immutable profile store before other Session constructions enter. Failure of
that first construction prevents replacement initialization in another lane.
After it succeeds, every lane independently performs its own original
`hia_describe`, manifest read and four profile reads, with the original source
and profile checks. Those observations can overlap; no response or receipt is
borrowed from another lane. Final rows retain the fixed fixture order, and each
controller's complete request inventory is still recovered from its original
directory. Mac and Android producers remain sequential. This scheduling changes
no context, Worker or process-owner deadline or the three-lane concurrency bound.

## Original budgets and terminal requirements

| Boundary | Limit and required observation |
| --- | --- |
| Existing lowerer/container setup | Original 60-second stage, including its capture cleanup |
| Existing additional Core setup | Original separate 60-second stage |
| Existing additional JSON/packet setup | Original separate 60-second stage |
| Installation identity query | Original 30-second bound |
| Each fixture context | 60,000 ms, observed against the original SQLite `created_ns`; no replacement context |
| Each original Worker | 120 seconds, 1 GiB, CPU quota 100%, nice 0 |
| Each complete target producer | `run_owned`, 180 seconds qualification and 3 seconds cleanup |
| Accepted target owner | `OWNED_PROCESS_COMPLETED`, return code 0, supervisor return code 0, no timeout, exit observed before deadline, leader reaped and final kernel ECHILD |

There are no CLI overrides for these limits. Component setup and installation
remain separate preparation stages; all eleven actual MCP workflows,
artifact readbacks, final Worker terminal observations and source rechecks
are inside the target's single original 180-second owner. The two target
owners are independent original invocations. An incomplete target is not
retried under another key or granted more time by this driver.

Each target retains a diagnostic `progress.jsonl` with at most 128 events
and 64 KiB. Its three lanes serialize bounded unbuffered appends and record
only closed stage/target names, a lane index, constrained fixture identifiers
and monotonic elapsed time. Symlinked, nonordinary, differently owned, multiply linked or unexpected-length
progress files are refused. The log contains no source, request parameters, private
paths or results. It adds no retries and changes none of the eleven subjects,
868 cases, source checks, deadlines or terminal requirements. A final progress
event cannot qualify a producer or device.

The process owner's local ECHILD result is not used to infer that remote
workers ended. The driver also compares the complete durable Runtime job
inventory with the exact dispatched MCP requests, including discovery and
readback, and uses ordinary `process_status` observations to require every
original Worker to be `succeeded`, exit 0 and
`terminal_publication_confirmed=true`. Each MCP Runtime process must close
with exit 0 as well. Terminal recovery then reopens each lane's exact original
configuration and observes only that controller's original job inventory.
It never moves a job to another controller or substitutes a new state directory
for an unknown original owner. The retained terminal table identifies each
owner's controller lane and binds its original durable record.

## Retained request and file custody

For each import, Core admission and emit, the driver reuses
`retain_selected_worker_report` to observe the actual durable owner, terminal
and complete original stdout/stderr. It then reads the original same-user
loopback job's `stdin.bin` and `request.json`. These are the files created by
Runtime's original operator launcher. A reconstructed request envelope is
never substituted for portable evidence.

The retention checks bind:

- The actual `stdin.bin` bytes, complete request digest, frozen Worker
  profile, catalog, tool, original arguments and completed response.
- The original `hia-agent-…` owner key, job ID, durable owner record,
  same-host job directory, Worker module entry, exact six manifest selections,
  original transport-arguments digest and resource limits.
- Runtime's complete process request digest, including the exact stdin text,
  command, environment, working directory and limits.
- The original raw Worker report and all three installation pins. Native
  helper bundles and a machine-proof profile are absent from this selection.
- Original files that are owned, bounded, ordinary, single-link and not
  group/world writable. Symlinks, changed inodes or metadata, duplicate JSON
  keys, nonfinite JSON and changed original bytes cause HOLD.

The administrator-pinned Runtime executable may have ordinary hard-link
aliases in its build directory. Its full bytes and metadata, including link
count, must remain stable during each read and its full SHA256 must match
before and after production. This does not relax the single-link rule for
portable inputs, original request/report files or source records, and does
not replace the selected executable with a copied binary.

The untouched supervisor request, raw receipt, producer stdout/stderr,
supervisor stdout/stderr and actual `run_owned` return are kept in the target
audit directory. `run_owned` adds the observed supervisor return code and raw
receipt digest to its returned Python object; those fields do not occur in
the raw supervisor receipt. The driver verifies that the portable owner is
exactly that original return and that its remaining fields equal the raw
receipt. The original command, environment, implementation and exact
180-second monotonic deadline must also match.

The `hepta.audit.six-owner-platform-producer.v1` PASS summary is created only
after that real invocation has returned the accepted original terminal. Its
hashes bind the target's subject table, actual capture, actual returned owner,
raw supervisor receipt, source tree and manifest, original installation and
profile. A saved earlier PASS or a metadata fixture cannot provide this
anchor.

## Portable bundle and unchanged consumer

The final `subjects/subjects.json` uses the original closed consumer schema.
Its references include all twenty-two rows in the consumer's target and
fixture order, all six original owner manifests, the full producer source
manifest, and the two original producer anchors. Full worker and process
audits remain outside the portable root because the consumer requires an
exact inventory with no unreferenced files.

The complete source map is one retained file containing every tracked path,
mode, byte count, SHA256 and Git blob identity. The map must reconstruct the
actual complete Git tree and exact file/byte denominators. The producer's
283 Python package files at e271 are represented in that map; they are not
copied as another 283 portable files. Source package and installation pins
are recomputed by the unchanged consumer's authority lists.

Equal raw Core and cases are retained once across targets. Equal canonical
Core is reused only after reading the actual candidate bytes from each
target, under a SHA256-addressed name, with an exact-byte equality check on
reuse. With the frozen eleven fixtures the expected portable inventory is
199 files: one source map, six owner manifests, twenty-two raw fixture files,
eleven canonical Core files, seven remaining files per target/fixture, four
producer anchor files and one top-level manifest. The original consumer's
512-file, 8 MiB per-file and 32 MiB total limits are unchanged and remain
authoritative.

Publication first constructs `subjects.pending`. Both original target owners
must complete, the source/binary/components must remain unchanged, and the
unchanged `RetainedScalarSubjects` must accept both target views of all
twenty-two subjects before the directory is renamed to `subjects`. A failed
or partial attempt retains its raw audit and pending files, sets HOLD and
does not publish the advertised final path.

The same retained objects may later be read by a separately identified device
consumer only when its complete `hepta/*.py` package matches the producer as
the original reader requires. Different tooling commits must retain their
own source identities. The retained producer's exact revision remains part of
the whole-source qualification.

## Run on the existing authorized development host

The following variables must contain reviewed absolute paths and frozen
identities. `RUNTIME_SOURCE` must be the clean checkout containing this exact
driver, and `EXPORT_OUTPUT` must be new and beneath the current non-root
user's owned `EXISTING_DEV_ROOT`. `HEPTA_COMMIT` must be one of the exact
revisions above and must match `HEPTA_SOURCE_ROOT` and the original cold.

```sh
python3.14 -I -B "${RUNTIME_SOURCE}/tests/hia_arm64_subject_export.py" \
  --runtime "${RUNTIME_BINARY}" \
  --runtime-source "${RUNTIME_SOURCE}" \
  --expected-runtime-source "${RUNTIME_COMMIT}" \
  --expected-runtime-binary-sha256 "${RUNTIME_BINARY_SHA256}" \
  --hepta "${HEPTA_SOURCE_ROOT}" \
  --expected-hepta-source "${HEPTA_COMMIT}" \
  --cold-report "${ORIGINAL_COLD_REPORT}" \
  --expected-cold-report-sha256 "${ORIGINAL_COLD_REPORT_SHA256}" \
  --environment-profile existing-dev-ssh-v1 \
  --existing-dev-ssh-target "${EXISTING_SAME_USER_LOOPBACK_SSH}" \
  --existing-dev-root "${EXISTING_DEV_ROOT}" \
  --output "${EXPORT_OUTPUT}"
```

The existing dev profile observes the existing same-user localhost SSH
identity, boot, original inode, Python, host-key policy and user systemd
resource properties. It does not provision credentials, rewrite known hosts,
start an SSH daemon or enable linger. The separate GitHub disposable profile
requires the original explicit `--allow-disposable-sshd` authorization and
actual GitHub-hosted environment checks.

On HOLD, keep the original output and sibling `.private` state. Use the
original Runtime config and original `process_list`, `process_status` and
`process_read` owners to reconcile incomplete work. The internal
`--produce-target` entry writes a CAPTURED report only; it cannot publish a
bundle or create its own accepted supervisor anchor.

## Source controls and qualification status

```sh
python3 -I -B tests/test_hia_arm64_subject_export.py -v
```

The existing `hia-explicit-product-integration.yml` source-control step runs
the same command beside its current producer/consumer controls and retains
`arm64-subject-export-controls.log`. Its path filters include the driver,
controls and this document. Every original step, route and 60-minute job
budget is preserved; this addition does not run or substitute a device gate.

These standard-library controls exercise actual file custody, complete-source
byte/mode comparisons, canonical deduplication, original request/process
bindings, per-lane controller recovery and rejection of changed
owner/deadline/cleanup metadata. Source-pair controls reject implicit or
unreviewed revisions (including the unselected 96cf ancestor) and ordered
substitutions between every pair of admitted checkouts.
The controller controls reject shared state,
cross-lane owner records, changed Worker profiles and missing original
terminals. The test
Worker and supervisor records are explicitly synthetic metadata. They do not
execute an HIA component, MCP worker, solver or target instruction and do not
produce a qualification bundle.

Passing source controls establishes the driver controls only. Real export
requires a complete original MCP run and both original 180/3 owners. Device
execution, final linking/loading and permissions, caller ABI observations,
installation/restoration, native Worker release, whole-language soundness
and optimization benefit remain separate qualifications.
