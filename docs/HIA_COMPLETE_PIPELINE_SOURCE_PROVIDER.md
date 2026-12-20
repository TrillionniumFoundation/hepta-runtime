# Complete pipeline source provider

The Runtime can select the paired Hepta complete pipeline source-export
producer through the existing HIA tools and durable process owner. This is
compile-only object delivery from an exact source export. It does not select
an installed native Worker release or authorize execution of the object.

## Administrator selection

Add all six fields to the existing `hia_worker` configuration, retaining the
normal host, Python, working-directory, private-state and installation pins:

| Field | Required value |
| --- | --- |
| `complete_pipeline_source_profile` | `hepta.hia.agent.complete-pipeline-source-object.v1` |
| `complete_pipeline_source_root` | Exact source export; equal to `working_directory` |
| `complete_pipeline_source_manifest` | Original complete pipeline `build.json` |
| `complete_pipeline_source_manifest_sha256` | Lowercase SHA-256 of all original manifest bytes |
| `complete_pipeline_source_cold_report` | Original successful cold report for that same source export |
| `complete_pipeline_source_cold_report_sha256` | Lowercase SHA-256 of all original cold-report bytes |

All fields must be present or absent. The profile is a closed enum; there is
no arbitrary launcher field. The manifest and cold report must be distinct
files. Other native helpers, selfhost producers, Typed workspace components,
hosted ARM profiles and Worker release/ledger selections cannot be combined
with this producer. The C703 build contract does not admit this route.

The host must satisfy the existing executing, writable Linux policy. Runtime
checks read roots, protected roots and separation from mutable state for the
source root, original manifest, cold report and both derived fixed paths:

- `<source_root>/tools/run_hia_complete_pipeline_source_worker.py`
- `<manifest_directory>/hia-workspace-compile`

Permitting only the manifest does not implicitly permit its sibling compiler.
The ordinary Python path, working-directory, state-root, artifact-root,
resource-limit and current catalog checks remain in force. Runtime does not
pretend to canonicalize a remote filesystem locally: the paired source Worker
separately verifies canonical paths, original file custody, exact source
authority and cold/build/image correspondence.

## Fixed launch and request ownership

The selected source entry is exactly:

```text
<configured_python> -I -B <source_root>/tools/run_hia_complete_pipeline_source_worker.py
```

Runtime adds the six fixed selection flags, original worker/backend/catalog
pins, state root, configured artifact roots and `--request-json-stdin`.
The model cannot choose these values in a tool request. The source branch
does not use an installed-module alias, enter a legacy helper scope or erase
`HEPTA_HIA_*_MANIFEST` environment variables. The Hepta source producer keeps
its original refusal of other active producers and ambient selections.

The existing canonical profile and request hashes include the complete
administrator selection. A changed manifest or cold digest changes those
hashes and the native process request, while a tool/request-key pair retains
the same durable owner key. Changing a profile therefore cannot obtain a new
execution by silently reusing the original key. Exact retries continue to
observe the original native job; Runtime does not add another journal,
replacement owner or relaunch path.

Omitted selection fields do not serialize, so the existing unselected
profile/request bytes and `-B -E -s -m hepta.hia_agent_worker` invocation are
preserved. Reviewed historical owners cannot introduce any of the six new
source fields. Their original observation contracts remain distinct from
current admission.

## Existing tool flow and bounded scope

Use `hia_describe` and read the server-issued profiles, examples and workload
schema. The twelve caller input schemas remain unchanged. The administrator
selection determines which finite route accepts a request.

1. Retain explicit primitive-v8/v9 Core JSON, a compile-only workload with an
   exported scalar entry, an artifact-byte/Core-admission objective and an
   explicit cost policy through the ordinary artifact tools.
2. Create a context with `baseline_program=null`. The Hepta service checks the
   compile-only workload and objective; a Runtime profile is not a substitute
   for admitting these retained contents.
3. Import a candidate with `change.kind=import` and `format=core-json`.
4. Verify only `subject={"kind":"core"}`, `claims=["core_admission"]` and
   `base_program=null`.
5. Emit `output_kind=object` with canonical codegen and at least one original
   verification receipt. Hepta independently requires exact same-context and
   same-candidate admitted receipts, retains the complete originals and calls
   the real `build_core_pipeline_object` API.

Runtime rejects visible unsupported requests before constructing a Worker
request or durable owner. These include lowering inspection, alternate
candidate import formats, patches, machine claims, generated executables or
shared libraries, Agent machine plans, empty verification-receipt lists,
evaluation, adoption, rollback and slot observation. Scope failures retain
the structured `E_HIA_COMPLETE_PIPELINE_PROFILE` classification; a catalog
change still takes precedence and requests fresh discovery.

The completed `hia_emit` and `hia_verify` results must contain exactly the
selected source-profile marker, target `x86_64-unknown-linux-gnu` and object
format `elf`. Other tools cannot introduce that marker, and an unselected
profile cannot accept it. Emission must identify
`hia-native-complete-pipeline-source` and preserve false values for linker,
LLVM codegen, external assembler, target execution and adoption. Verification
keeps the ordinary complete subject/installation/checker binding and the
Core-admission method. An outer source marker cannot promote a machine proof.

## Custody and qualification

The Hepta producer retains the original Core, canonical Core, workspace,
source context and source binding, full source manifest, original cold report,
complete operator manifest and complete compiler executable. Emission retains
the full original `core.o` and `workspace.receipt.json`, with the outer
context/candidate/verification joins. The original API owns its bounded
process capture, ELF/symbol checks and two-file publication transaction.
Runtime transports and authenticates that service result using its original
durable native job and complete terminal report.

The inner receipt's false qualification fields remain unchanged. This
adapter does not replace them with an MCP pass, an installed-Worker alias,
target execution, compiler refinement or universal safety. A fresh producer
entry and a replay observation are different events.

The sibling `hia_complete_pipeline_provider_tests.rs` contains source-level
controls for all-or-none selection, path policy including derived executables,
exclusive producers, unchanged default serialization, fixed isolated argv,
durable request binding, preflight diagnostics, terminal profile/target/scope
binding, caller-field refusal and historical-owner exclusion. Its Worker
reports are explicitly synthetic. Run these through the existing locked,
process-isolated Runtime test gates on the authorized dev host or CI, in both
feature configurations. Formatting alone is not a Rust test result.

Full integration additionally requires the matching Hepta catalog projection,
the current exact source authority, a fresh successful same-source cold,
the paired Hepta native source-worker gate, and actual ordinary MCP admission,
emission, restart and original-job replay evidence. Generated objects remain
unexecuted in this route. Source controls cannot satisfy those native or
installed-service gates.

## Catalog description compatibility

The current catalog describes the source producer's explicit v8/v9 input
schemas and preserves all twelve tools, all input/output schemas and their
annotations. Its byte identity changes to
`0a5897f6b31fed8cb45fba045573061c74b1da3bc63ec40ac9eb0c60f0bfdb56`.
The previous 451,039-byte catalog remains an exact retained observation
contract with identity
`6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18`.

An existing complete owner keeps its original catalog, request body, selected
profile, job identity and terminal observation. The retained view can neither
admit a new request nor obtain a current release lease. It does not add v9
capability to the old worker or reinterpret its source profile. New requests
require the current explicit catalog pin and matching Hepta installation.
The separate eleven-tool C703 contract remains unchanged. This source and
catalog update is not a new native Worker or Runtime MCP qualification.
