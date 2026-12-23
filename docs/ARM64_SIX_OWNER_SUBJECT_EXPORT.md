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

## Explicit current pair and historical source selection

The reusable `hia-arm64-retained-subjects.yml` workflow retains
`legacy-78dc` as its default, selecting Hepta
`78dc7aff54ffa76d677ab5e316795b448fb1d78f` and the exact Runtime event head.
The independent `hia-current-pair-arm64.yml` caller explicitly selects
`current-source-pair-v1` on the existing `ubuntu_22_04: true` lane, only for
matching pull requests or pushes to `main`. That profile binds one reviewed
complete Hepta commit
to the actual tracked `config/hia-source-pair.json` bytes, complete Runtime Git
inventory and catalog. It does not resolve a branch or admit arbitrary HEADs.

Both profiles run the same Linux ordinary MCP exporter with disposable SSH,
then transfer the complete original bundle to their own same-source native
Mac retained consumer. The two target producers retain their original 180/3
owners, three MCP lanes, 22 subjects and 868 cases per target. The Mac consumer
retains its original mode, SDK/loader/ABI observations and external 90-second
terminal. See [the source-profile workflow](HIA_ARM64_GITHUB_QUALIFICATION.md).
The old Ubuntu 24.04 triggers, gates and refusal evidence are preserved. The
current Ubuntu 22.04 path does not establish that the 24.04 refusal is fixed,
and it creates no new device endpoint or manual dispatch entry.

The original `HEPTA_SOURCES` set keeps all six previously admitted exact
revisions: the original three below, `2d69147fba56a459417a461ac4fb9e2bdcd40bf3`,
`647eb99e022723310a6fecd8cb4f3cb135ace266` and `78dc7aff54ffa76d677ab5e316795b448fb1d78f`.
A separate `CURRENT_PAIR_HEPTA_SOURCES` set admits exactly the reviewed current
pair. The explicit selection follows the original target requests and complete
source checks; it cannot substitute one reviewed checkout for another.
Changing this selection grants no old cold, producer or consumer qualification.

Each source requires its own matching cold, owner preparations, installation
query and complete fresh producer qualification. The source controls exercise
actual inert file bindings and refusal paths; they run no HIA or MCP product.
The table and review below document the original source selections. Their
results do not transfer to the current profile, an installed release, Android
execution or a whole-platform ABI claim.

## Frozen inputs and actual entry points

The original first three reviewed selections were:

| Source revision | Selection |
| --- | --- |
| `e271a4c6190bb50e8fc072303a56ba2090f61fbc` | Original retained producer pairing |
| `3ddbff7718f24c51c1a7e6d506d8ba01b6b6880f` | Previously reviewed pairing; retains its own qualification requirements |
| `6062ee0fff7d8d53db0021c006360c89d2f9debc` | Historical source pairing, requiring its own fresh complete export |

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

Three independent MCP streams claim each original fixture exactly once from
a shared bounded queue and finish its complete chain before claiming another.
The final subject rows retain the original fixture order. Their
request-key namespaces and controller state directories differ, while their
frozen Worker profile is identical within a target. Each lane retains its
original Runtime configuration; only `state_dir` differs from the target's
base configuration. The remote owner directory, Worker state, six selected
owners and resource limits stay unchanged. Runtime exclusively locks its
controller directory, so parallel processes cannot share that directory.
The first Session construction initializes the shared store under a gate;
later lanes still obtain their own discovery responses and validate their own
profiles. A failed first Session cannot be replaced by another initialization.
This scheduling changes no context, Worker or process-owner deadline.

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
explicitly admitted revisions described above and must match
`HEPTA_SOURCE_ROOT` and the original cold.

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
unreviewed revisions (including the unselected 96cf ancestor) and all six
ordered substitutions between the three admitted checkouts.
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
