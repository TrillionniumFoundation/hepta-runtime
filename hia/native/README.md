# HIA native runtime

This directory holds the current HIA implementations, ABI contracts and
reproducible qualification inputs. The retained production target has **136 MCP
handlers**; no production handler is declared replaced. `whole_runtime_replaced`,
`production_activated` and `old_stack_removal_qualified` remain **false**.

## Current production declarations

The separate `current_production_declarations` projection in
`runtime_mcp_sources.json`, bound by `migration.json`, reads the current
repository-level `src/mcp/server.rs`. On 25 December 2026 it contains **138
declarations: 39 with retained HIA source registration and 99 unregistered**.
`hia_slot_status` and `process_retire_unobserved` are included as unregistered
current declarations. Their presence does not create a native owner or change
the retained 136-declaration build input below.

The existing CI coverage command checks the complete current projection,
source bytes and migration binding by default:

```sh
python3 -B scripts/check_hia_rewrite_coverage.py
```

Run that command from the repository root. After a reviewed source declaration
change, add `--write-current-declarations` to refresh only these two current
annotations. The refresh first verifies every retained direct owner and leaves
historical registrations, build inputs and qualification flags unchanged.
Missing or stale projections fail the normal check. The stricter
`--require-source-complete` gate continues to fail while unregistered routes
remain; current inventory consistency does not qualify production replacement.

## Source identities and coverage

| Input | Exact Git identity |
| --- | --- |
| Production target (`main` snapshot) | `d3d75c30719db966b004756f610007a7c723729e` |
| Historical comparison baseline | `a0dcdda1991ec536d5e2d252c006a778993fa566` |
| Hepta compiler | `d3e2c90173cf733e42b299d0c4274df4b593a12f` |
| Native platform | Linux x86-64, LP64, SysV AMD64 |

[migration.json](migration.json) registers native sources, historical comparison
owners and remaining system owners. Its digest-bound
[migration_target.json](migration_target.json) separately records the target:
**474 files under `src/`, plus `Cargo.toml` and `Cargo.lock`**. Relative to the
historical source, **49 source files were added, 51 changed, and both Cargo
files changed**. The historical inventory has **125 handlers**; the target adds
11 across REA and weights. Old parity does not qualify these new or changed
owners.

The snapshot reconstructs the Git source tree and modes. An independent target
checkout verifies source bytes, Cargo declarations and handler names. This
identifies the target without qualifying its behavior.

## Component domains

ABI and composition manifests define each owner's scope:

| Domain | Native owners and compositions |
| --- | --- |
| Text and files | Byte/protocol primitives, line endpoints, text budgets, typed batch planning, application and annotated diff, atomic writes, exclusive local creation, filesystem parity, delta, editable content, history and locks |
| Read services | Path policy/canonicalization, stat/version, local I/O, multi-read, file-info, view parameters/calls/rendering/cache and literal/regex search |
| JSON and numbers | Locked serde-compatible JSON/number behavior, private RawValue expansion at typed boundaries, finite binary64 arithmetic, private Bellman numerical core and canonical commitment |
| Identity and requests | Caller authority, KDF/AEAD/nonce/records, entropy, operation/request scope, request context and result publication |
| Configuration and sessions | Configuration, regex syntax/HIR/NFA/matching, client/session context and workdir state |
| Shell and effects | Admission, terminal cleaning, execution composition, effect fences, prepared processes, foreground/output/background state and capture preparation |
| Retained results | Private safe DTO admission, typed record JSON, retention and validation, record I/O, directory leases, archive metadata, publication and store graphs |
| MCP composition | Catalog/admission/protocol, view/workdir gateways, static image packers and public exchange/reference fixtures |

The Bellman numerical core and its separate commitment owner cover typed
calculation, canonical serialization, and request/plan hashing. The commitment
owner accepts the implementation digest only through its trusted private
input. Public JSON admission, installed implementation authority, deadline and
async permit/cancellation ownership remain separate work. Each other owner or
public composition also retains its declared limits. Complete service closure still
requires production routing, persistence/restart and unknown-outcome recovery,
SSH/SFTP/HTTP/PTY, full editing/delta behavior, REA, documents/worksheets, model
workers, deployment ownership and additional platforms.

Both `serde_json.hepta` and the public frontend's `serde_json_span.hepta` include
private RawValue expansion. The frontend distinguishes generic Value positions,
the typed argument map, selected request IDs, typed string fields and ignored
struct fields. It retains the SDK's silent-discard and protocol-error routes,
including reuse of the connection by a following valid request. Complete
original public comparisons and the additional typed-boundary Rust replays
are independently required; the shared-parser comparison alone does not
qualify the frontend. [The public ABI](runtime_mcp_abi.md) records the exact
scope, capacity continuation and error precedence.

The private [Local Create owner](local_create_file_abi.md) preserves exclusive
pathname creation, 2 MiB write chunks, partial writes, interrupted syscalls,
WriteZero and one-close descriptor retirement. Seven registered suites cover
the blocking leaf, segmented poll continuation, held completion ordering,
actual filesystem behavior, build provenance and evidence refusals. Twelve
recorded original commands freshly build two locked Rust references and
replay the 357 ordinary and 43 held root processes. This retains the original
Tokio 1.53.1 reference profile; the target Tokio 1.53.3, full create
orchestration, cancellation, cache publication and public admission require
their separate qualification boundaries.

The [Text Editor parameter owner](text_editor_params_abi.md) projects all four
commands and six fields from the shared canonical map. Two native suites
retain 1,992 semantic inputs and complete capacity/continuation records. Its
separate fresh locked reference uses the unchanged target types and exact
serde 1.0.229 / serde_json 1.0.151 dependency profile. Typed projection does
not activate a filesystem handler or replace a public route.

<!-- BEGIN CURRENT HIA SOURCE REGISTRATION -->
## Current public HIA source registration

The current default entry is `scripts/hia_native_runtime_mcp_build.py`.
These counts are derived from its selected HIA frontend, the actual
continuation target table and direct/packed build members:

- 39 source-registered routes; 97 unregistered declarations out of 136.
- 166 direct HIA members, 144 descriptor slots, 8 separately packed HIA members.
- The entrypoint expects 220 physical images and 388 runtime HIA images.
- The complete current source binding contains 3345 inputs.

| Owner slot | Selected HIA owner | Registered public names |
|---:|---|---|
| 2 | `native/view_gateway.hepta` | `view` |
| 11 | `native/config_rea_profiles_owner_span.hepta` | `effective_config`, `host_list` |
| 13 | `native/workdir_gateway.hepta` | `workdir` |
| 20 | `native/execution_controller.hepta` | `execution_shadow_admit` |
| 21 | `native/filesystem_gateway.hepta` | `directory_create`, `directory_move`, `file_move` |
| 37 | `native/text_editor_gateway.hepta` | `text_editor` |
| 47 | `native/batch_gateway.hepta` | `batch_edit` |
| 57 | Packed Bellman capability | `weight_bellman_plan` |
| 59 | `native/extract_gateway.hepta` | `extract_lines` |
| 64 | `native/text_publication_gateway.hepta` | `text_file_write` |
| 73 | `native/public_upload_io_gateway.hepta` | `binary_patch_inode`, `binary_read`, `binary_upload`, `binary_write`, `file_info`, `read_multiple_files` |
| 83 | `native/public_health_gateway.hepta` | `host_health` |
| 89 | `native/public_weight_profiles_gateway.hepta` | `weight_profiles` |
| 92 | `native/public_rea_profiles_gateway.hepta` | `rea_static_profiles` |
| 98 | `native/public_hia_worker_gateway_v1.hepta` | `hia_adopt`, `hia_artifact`, `hia_candidate`, `hia_context`, `hia_describe`, `hia_emit`, `hia_evaluate`, `hia_inspect`, `hia_read`, `hia_rollback`, `hia_verify` |
| 120 | `native/public_service_gateway.hepta` | `service_status` |
| 126 | `native/host_processes_call.hepta` | `host_processes` |
| 128 | `native/public_process_list_gateway_v1.hepta` | `process_list` |
| 142 | `native/public_process_wait_gateway_v1.hepta` | `process_read`, `process_status`, `process_wait` |

Run the source consistency gate with:

```sh
python3 -I -B scripts/hia_native_compact_dispatch_registry.py --source .
```

Source registration does not qualify native execution, public tool semantics,
installation, production activation or removal of the previous stack. All
current qualification flags remain false. The image counts above are build
expectations until the complete current graph is rebuilt and its native
behavior and installed acceptance gates pass for the same exact source tuple.
<!-- END CURRENT HIA SOURCE REGISTRATION -->

Historical component and earlier public-graph qualifications remain bound to
their original complete source inputs. Their records and original verification
domains remain unchanged; they do not qualify this current registration.

## Historical public local filesystem composition

The retained [58-image public stdio test profile](filesystem_public_abi.md)
advertises eight tools: `host_list`, `effective_config`,
`execution_shadow_admit`, `view`, `workdir`, `directory_create`, `file_move` and
`directory_move`. The three local filesystem methods call the actual typed,
fence, shared Session, installed configuration, path-policy, request-scope,
canonical-key, descriptor-effect, cache and publication owners. JSON fields do
not select private state or internal child instances. The real fence permit is
held across each admitted method and released after its terminal completion.

A separately linked observer executable shares exactly the same 58 freshly
compiled images. It has two real Session/cache instances and one shared installed
configuration/fence owner. This private observer is never selected by public
stdin. The mandatory native producer runs 28 observed processes for all 323
public attempts plus nine explicit cache/filesystem controls. A separate 26
ordinary-stdio processes cover 317 public attempts and five filesystem controls,
including real EOF and BrokenPipe. These two domains overlap and their totals
must not be added as independent semantic cases.

Native admission reads complete source, compiler, linker/packer, both ELF images,
all 68 fixed patches, actual streams, state snapshots and syscall/continuation
records before the unchanged Rust reference runs. Only then are the owned test
files archived with their full bytes, raw Unix names, modes, attributes, hardlink
relationships, symbolic-link targets and FIFOs. The original stage reconstructs
the same absolute paths, runs the fresh fixed-Rust-1.95 reference and requires
complete response/state/filesystem comparison plus six groups of 42 physical
evidence refusals. Pure retained readers never restore paths or start HIA/Rust.

The configuration span owner also serves these public methods. Its remote-policy
op8 borrows the complete input and grows an error response before changing state;
it no longer expands unrelated work regions for a long path. Its legacy u32
success channel remains an explicit representability boundary. Configured-fence
focused observations and larger remote-policy errors are separate evidence from
the 323-attempt SDK domain. Remote filesystem execution, general concurrent HTTP
routing, unconstrained regex resources, the full 136-handler production target and production
activation remain unfinished. The original implementations stay in place.

## Inventory and target checks

The current target check needs a separate exact historical checkout at
`a0dcdda1991ec536d5e2d252c006a778993fa566`. Its `--target-root` must contain the
complete target source pinned by this checkout's `native/migration_target.json`
(currently `0d6496483b0119bc8a55ee08779ac4e4d4ec0366`). Run it from this checkout:

```sh
python3 -B scripts/check_hia_native_target.py \
  --historical-root /absolute/path/to/exact-a0dcdda-checkout \
  --target-root /absolute/path/to/exact-0d64964-checkout
python3 -B scripts/check_hia_native_target.py \
  --historical-root /absolute/path/to/exact-a0dcdda-checkout \
  --target-root /absolute/path/to/exact-0d64964-checkout \
  --require-complete
```

Omitting `--historical-root` makes the checker inspect this checkout as the
historical baseline. That is not valid for the current source, whose handler
inventory has evolved. Omitting `--target-root` is allowed but reports
`target_checkout_verified: false`.

The component registry and its original public tests run from an explicit
historical public source view. It restores the exact 58-image graph and leaves
all unrelated current qualification bytes unchanged. The current launcher first
replays the complete admitted source relations for the unchanged historical
reader; it never changes this checkout's current default entry.

```sh
python3 -I -B .github/scripts/hia_native_prepare.py materialize \
  --source "$PWD" --output /absolute/path/to/new-historical-public-profile
python3 -B /absolute/path/to/new-historical-public-profile/scripts/check_hia_native_inventory.py
python3 -B /absolute/path/to/new-historical-public-profile/scripts/check_hia_native_inventory.py \
  --require-complete
```

Valid source checks return 0. With their exact required source inputs, both
`--require-complete` checks return **2 / INCOMPLETE**. A source-custody error
returns 1 and must be resolved before an incomplete-coverage result can be
reported. The historical view retains its own target snapshot and is not the
current target checkout. Completion flags cannot substitute for implementation
and behavioral proof.

## Retained component and historical public qualification

The builder checks the pinned Hepta commit/tree, source bytes, compiler fixed
point and module provenance. Run qualification on the configured development
host per `AGENTS.md`, with a fresh output directory outside Git.

Build/test dependencies include Python 3.11+, a C toolchain, Rust **1.95.0**,
Cargo and that toolchain's rustfmt. Independent Python references use the locked
requirements below. Required Linux kernel controls and GNU assembler/linker
fixtures must be available; their suites do not silently skip them.

```sh
python3 -m venv /absolute/path/to/hia-reference-environment
/absolute/path/to/hia-reference-environment/bin/python -m pip install --only-binary=:all: \
  -r tests/hia_native/python-reference-requirements.txt

/absolute/path/to/hia-reference-environment/bin/python -B scripts/qualify_hia_runtime_native.py \
  --hepta /absolute/path/to/pinned/Hepta \
  --output /absolute/path/to/new-native-result

/absolute/path/to/hia-reference-environment/bin/python -B scripts/compare_hia_runtime_rust.py \
  --output /absolute/path/to/new-native-result \
  --rustc /absolute/path/to/rustc
```

Both phases are required and run inside the source view created above. CI uses
one fresh cold/build job, ten native partitions, a native collector, eight
original comparison partitions and the final collector. The retained registry
contains 87 component builds, 225 native suites, 81 original Rust recipes and
195 HIA sources. Current83 qualification is a separate mandatory job; these
historical public results do not qualify its current framing or SDK behavior. The ten independent rendering,
cache, history and session suites occupy `view_components`; the twenty
read, parameter, caller, public MCP and filesystem suites retain their producer order and
fixture retirement together in `view`. Each suite and original recipe still
executes exactly once under its existing process and job deadline.

The independent `storage` groups retain all thirteen native processes, nine
fresh original recipes, twenty-five retained evidence refusal controls and
five additional RawValue controls. Their thirty
images and six private graphs must be rebuilt against the current shared
owners; prior branch receipts do not qualify changed JSON or regex children.
Public admission, the global archive mutex and restart/cancellation behavior
remain outside the private storage contracts.

Original receipts preserve shared process attribution and the two fresh typed
span reference builds, including their compiler version, materialized source,
executables and complete input/output bindings. Missing, failed, duplicated or
altered evidence cannot qualify the combined tree. Earlier branch results
cannot qualify new sources.

## Repository and evidence retention

Keep current HIA sources, ABI contracts, build tools and reproducible tests.
Retain original runtime owners until production replacement and removal gates
close. Preserve actual failure results, raw process output, regression inputs
and source/compiler/manifest identities. A rerun receives its own result
directory. Existing consumers of `docs/qualification` and `tools/x230` must stay
reproducible.

Authoring scratch, intermediate variants, compiler caches and local binaries
belong outside Git. Required executable fixtures and raw Unix filenames,
symlinks or FIFOs remain inside qualified evidence archives. Git history keeps
the former development narrative; this document describes the current layout
and its qualification requirements.


The private [complete Local Create composition](local_create_spec_abi.md) has a
separate target Tokio 1.53.3 reference. It joins the existing source/parent,
whole-worker mkdir, segmented exclusive-write, inline-close, canonical-key and
ViewCache owners in the original body order. Five registered suites retain
38 ordinary and 15 held-boundary native cases, complete response/file/cache
observations, 20,207 typed calls and strict build/evidence controls. Six actual
original processes freshly build and replay the unchanged selected source with
Rust 1.95.0. This qualification does not activate the public TextEditor gateway,
change the older leaf's Tokio provenance, or qualify removal of the old runtime.

## Current compiler source and cold admission

The current service source package is authored from Hepta commit
f66983d12272b84e296554135e2b40dc64bba64c (tree
273e7987315e3b3bb4ab949e51de93a4aa4019d0). Its compiler profile is produced
through the original native cold admission: 1,911 source files, all 60 phases,
479,890 nodes and the unchanged 180-second qualification plus 3-second cleanup
bounds. The complete source map includes the source contract document itself;
the profile author checks every admitted name and digest. B3 is 645,560 bytes
with SHA-256 0cd520f5960a879313d4f93c760b00db5ca73988d41b30b1cc4ee8c66014dad2.

The current-member bridge retains all seven original capacity profiles and
source, image, ABI and manifest checks. Full current public graph qualification,
production activation and removal of the old runtime remain open gates.


## Explicit rebuilt 7dffa867 campaign, 2026-12-09

The separately selected profile is native/current_hia_compiler_7dffa867_rebuilt_20261209.json.
It selects the same complete 7dffa867 source and measured compiler image with newly produced
cold and process-owner evidence. The preceding fc5e and 7d profiles, entries, readers and
case programs remain byte-for-byte intact. These source records do not qualify the new
original 53 plus postfork 9 native run, whose complete original 300-second budget remains.

The generic public-host-processes-current-v1 preparation key selects the new whole source
tuple. Its preceding 53ce7d73 tuple is retained exactly under
public-host-processes-current-53ce7d73-retained-v1; the old key-value pair is not unchanged
in place. The complete new preparation source has an exact inverse to 53ce7d73. No old
qualification is transferred to either source-profile selection.
