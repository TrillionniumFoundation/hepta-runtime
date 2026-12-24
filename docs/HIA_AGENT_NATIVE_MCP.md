# HIA Agent-native tools in hepta-runtime

The optional `hia_worker` configuration registers twelve HIA tools in the actual
Rust MCP router. The worker emits x86-64 machine code and ELF objects through
an administrator-selected HIA producer. The default is Hepta's direct backend;
an explicitly pinned standalone selfhost compiler supports a bounded canonical
object path. An explicit pure-u8 scalar shared profile adds independent final-byte
validation before publication. The Agent selects program changes and, for the direct producer,
explicit machine plans. The adapter runs no profitability optimizer and offers
no implicit compiler or assembler fallback. Separate operator selections add
finite macOS/Android ARM64 objects, versioned HIA component owners and an
independent supplied-object proof without target execution. An explicit complete
pipeline source selection connects the HIA backend producer to the same ordinary
MCP tools and durable request owner; its output remains a compile-only ELF object.

The tool family is disabled unless an administrator configures a pinned worker.
The source contract is `src/mcp/hia_tool_catalog.json`. `tools/list` preserves its
input and output schemas, including nullable references and conditional claims.
Both requests and complete worker reports are checked against that contract.

## Configured HIA discovery before worker access

The existing `effective_config({})` tool exposes an optional `hia_worker`
summary when HIA is configured. It identifies the configured host alias, the
runtime's build-selected contract (`default` or `c703-native-v1`), selected
component presence and finite Typed/ARM/complete-source profile names. The original host
permission fields remain the authority for configured execution and write flags.
If HIA is absent, this field is omitted and the existing result shape is preserved.

This is a strict allowlist projection of the validated loaded configuration.
It reads no worker files and starts no worker process, so an unavailable HIA
discovery request does not prevent this separate configuration observation.
The scope is always `configured_profile_only`; `worker_probe_performed` and
`installed_identity_verified` are always false. Private paths, interpreters,
manifest pins, installation digests and raw policy are never returned. A selected
native Worker remains observable when new execution or write permission has
been withdrawn; this observation grants neither permission nor adoption authority.

Use the summary to identify the configured host and profile family. Actual
installation identity still requires the original worker's complete manifest
and catalog-bound resource observations through the normal HIA path. A timeout
preserves the original request and owner binding; this summary does not rebind
or retry that operation. Retained `effective_config` results must still match
the complete production projection and its strict nested field allowlists.

## Keyed slot observations

The default catalog adds `hia_slot_status` to the existing eleven tools. Its
request is a strict object with `catalog_sha256`, `request_key` and
`target_slot`; it does not accept a host, execution profile, context, command,
lease or adoption flag.

```json
{
  "catalog_sha256": "ACTUAL_SELECTED_CATALOG_SHA256",
  "request_key": "agent-session/slot-observation/1",
  "target_slot": "application/main"
}
```

Allocate a new request key when the Agent needs a fresh snapshot. Repeating the
same key and arguments returns the original snapshot, even after another request
has adopted, rolled back or released a lease. Changing arguments under that key
is a conflict and does not allocate another owner. A transport interruption keeps
the original tool, key, arguments and job identity; it does not authorize a new
request merely to recover the missing result.

A completed result echoes all three request fields and includes `present`,
`current.generation`, `current.epoch`, `active_artifact`, `context`,
`in_flight_leases` and `snapshot_is_adoption_authority:false`. Generation and
epoch are canonical decimal strings checked against the full u64 range; the
lease count is an exact JSON u64 integer. An absent slot has version 0/0, null
artifact/context and zero leases. A present retained generation zero remains
distinct from absence. An invalid stored row or missing active version is
rejected. Slot, version and lease reads share one coherent SQLite view.

The observation acquires no lease and changes no slot, version, artifact or
execution authority. Its durable request/result record is retained for exact
replay. The reported version is a snapshot, so a later adoption must still pass
the existing conditional generation/epoch checks, verification receipts and
operator execution policy. The separately selected Typed workspace profile
continues to reject slot observations with `E_HIA_TYPED_WORKSPACE_PROFILE`.

The required `native_observation` object identifies the original request's
observed components independently:

| Component | Required native observation when that component is selected |
| --- | --- |
| `journal` | Actual loaded manifest/source/image hashes, tool ordinal 13, effect stage 5/action 1, state hash and the original HIA journal request digest |
| `slot_ledger` | Actual loaded manifest/source/image hashes, snapshot opcode 2 and its returned receipt hash |

Each component is null when its implementation is hosted. A bundle may select
only one component or neither; the existence of `native_helpers_sha256` does
not establish that both entries ran. `observation_scope` is
`original_request`; replay retains the original fields and does not claim a
new entry. The record always has `is_formal_proof:false` and
`execution_authority_granted:false`.

The journal digest hashes the HIA service's canonical binding
`{"tool":"hia_slot_status","arguments":...}`, adding
`selfhost_execution_backend` for the explicitly selected selfhost execution
profile. It is different from the Runtime worker-envelope digest. Hosted ARM
and Typed profiles already prohibit a native-helper bundle. Runtime validates
the original journal binding and the complete pinned worker/profile/bundle
report. The trusted worker validates bundle members and captures entries after
the actual native wrappers return; these observations are not remote attestation
or a universal machine-code safety proof.

The default twelve-tool catalog does not change the eleven-tool
`c703-native-v1` build family. The exact prior `ecbaecaa…2cf29` catalog is kept
as `hia_tool_catalog_retained_ecba_v1.json` alongside the older retained
`ef881…` catalog. The prior twelve-tool `967184…e771` contract is also retained
byte for byte as `hia_tool_catalog_retained_967184_v1.json`. Such a view is reachable only through an existing complete
original owner binding. It preserves that owner's original schemas and Typed
capability without admitting a fresh request under an old catalog or adding
execution/terminal-consumer authority.

## Complete source producer and current catalog

### Current source selection

The selected Hepta source is
[`94929879cc198ea2be2e011944dfa471cdd30a37`](https://github.com/TrillionniumFoundation/Hepta/commit/94929879cc198ea2be2e011944dfa471cdd30a37).
Runtime embeds its exact 679,909-byte default catalog:
`f8db4c9da2e5a2ee4d647df29bb145048e983423b2c846fa1cd25ecf2213e171`.
This is the catalog's source identity, not an installed Worker identity or a
claim that the selected source pair has passed its native qualification.

The active common, audited, explicit product and ARM workflows and both
execution drivers select this same revision. The Runtime half is the exact
candidate commit recorded by each original qualification. The source-pair
record retains both complete Git trees, the executable, matching cold and
ordinary MCP owners. Installed identity and recovery come from the actual
selected installation. See [current source-pair qualification](HIA_SOURCE_PAIR_INTEGRATION.md).

### Catalog behavior and retained observations

The current `hia_candidate` description differs from the retained complete
`6762588b7fc910a444726ec6fe83855372ae4983ab1ddc14f53d67791d91af7b`
catalog; all twelve input and output schemas remain unchanged by that revision.
Runtime keeps the original 676 catalog bytes for complete original-owner
observation. It does not use that retained view to admit a fresh request or
change the C703 contract. The source controls reverse only the reviewed
description change and compare the complete original catalog JSON.

The current increment adds `module-workspace-json.v1` to the explicit Typed
workspace import and describes its native graph, admitted Core, original wrapper,
deterministic old-wire projection and separately retained contract receipt.
Runtime checks the same selected Typed profile before dispatch and when accepting
a completed candidate. The other eleven tools, every result schema and every
annotation retain their exact prior values. This import grants no execution or
activation authority. The separate `c703-native-v1` family is unchanged.

The preceding 451,075-byte `28673d…be2f` catalog is retained byte for byte as
`hia_tool_catalog_retained_28673_v1.json`. Only a complete original owner may
select that observation view. It keeps its original Typed, complete-source,
scalar-call and Core-equivalence capabilities, including `hia-asm.v2` imports,
but cannot acquire module imports or admit a fresh request under its old pin.

The previous surface syntax increment added `hia-asm.v2`; it normalizes to the
existing Core representation and canonical `hia-asm.v1` output without selecting
an optimizer or granting execution authority. The separate C703 family continues
to reject v2 assembly and module workspace imports.

The preceding 451,039-byte `6b6800…5e18` catalog is retained byte for byte as
`hia_tool_catalog_retained_6b68_v1.json`. Only an already bound original owner
may use that view. It keeps its original Typed, complete-source, scalar-call
execution and Core-equivalence result observations. It does not admit fresh
requests or v2 input, and does not transfer a historical qualification to this
source pair.

The earlier complete-source increment from `967184…e771` to `4a5af01c…98abf`
added three descriptions for that finite route; those definitions remain intact.
The scalar-call execution increment added the evaluate/adopt descriptions and
optional execution marker with mutual exclusion from the selfhost execution
marker. The subsequent `6b6800…5e18` increment added the scalar-call Core
equivalence method and its baseline/claim/checker constraints in three
verification result branches. The 440,719-byte EBE catalog remains an exact
retained-owner view with its original scalar and complete-source selections.
See [the explicit scalar-call profile](HIA_SCALAR_CALL_EXECUTION_MCP.md) and
[its administrator example](../config/hia-worker-scalar-call-execution.example.json).
Only `hia_emit` and `hia_verify` result schemas gain the explicit
`complete_pipeline_source_profile` branch. With that marker absent, their
complete preceding result schemas remain the exact conditional alternative.
The source branch binds Linux x86-64 ELF output, Core admission and the HIA
complete pipeline backend; it grants no target execution or adoption authority.

See [Complete pipeline source provider](HIA_COMPLETE_PIPELINE_SOURCE_PROVIDER.md)
for the six-field administrator selection, fixed isolated source launcher,
original manifest/cold-report custody, request ownership and qualification.
The existing `effective_config` summary reports only the finite
`complete_pipeline_source` enum. It retains false probe and installed-identity
claims and exposes none of the selected paths or digests. The corresponding
[example configuration](../config/hia-worker-complete-pipeline-source.example.json)
requires real original manifest, cold-report, Worker and backend identities.

The exact `4a5af01c…98abf` catalog remains available only when an original
retained owner already binds it. It keeps twelve-tool observations, its original
Typed capability and complete-source profile, without acquiring scalar-call
execution. The earlier `967184…e771` view still excludes complete-source profiles.
Neither retained view is current admission or authorizes a replacement job. The separate eleven-tool
`c703-native-v1` family continues to reject this selection. New source pair
results must come from the original native gates described in
[Source pair qualification](HIA_SOURCE_PAIR_INTEGRATION.md).

## Current v2 and checked release qualification

The audited native integration keeps its original Core-JSON and lease controls
and adds `--assembly-v2`: all twelve tools consume explicit v2 source through
verification, native evaluation, adoption, rollback and keyed slot status. After
restarting the actual Rust controller, the original v2 import and slot response
must replay without a new worker job. The native journal/slot-ledger scene stays
an additional independent observation.

The scalar-call integration discovers `hia-checked-release-v1`, passes the
issued objective artifact to an independent context and binds its acceptance
profile. Its original repeated-call and depth-four execution cases remain
required. An additional third scene imports different baseline and candidate
Core, obtains Core admission, all-input behavior equivalence and final-image
refinement, then observes both actual loads and adoption. Omitting any of the
three required claims from evaluation or adoption must preserve the exact
refusal; all six refusals, successful calls and original owners are replayed
across an actual Runtime restart. The scene consumes its original 3 + 5 + 30
proof/execution query occurrences and both native subjects. See
[the complete scalar qualification contract](SCALAR_CALL_MCP_QUALIFICATION.md)
for the unchanged budgets and the explicit private-local SSH development
selection. The profile remains limited to the installed checked execution
domain and adds no tool field or general execution authority.

[The source-pair manifest](../config/hia-source-pair.json) records the selected
Hepta source, exact catalog, registry/SUPPORT digests and default Worker/backend
identities. Optional producers, native helpers and execution selectors require
their own actual installation manifest; the default pins cannot replace those
identities. Source pairing does not assert a successful cold, MCP or deployed
service outcome. See [catalog synchronization](HIA_CATALOG_SYNCHRONIZATION.md)
and [source-pair qualification](HIA_SOURCE_PAIR_INTEGRATION.md).

## Retained scalar-call source pins

The preceding twelve-tool contract, now retained for original owners, matches
the exact Hepta source
[`21328c9acefd6edc105cf92106026b15758ca11c`](https://github.com/TrillionniumFoundation/Hepta/commit/21328c9acefd6edc105cf92106026b15758ca11c)
(tree `32c5ee9fa7350a25eefe3fee11320e2470714e17`). Its independently
recomputed installation identities are:

| Identity | SHA-256 |
| --- | --- |
| Worker inventory | `7020b8c443996355229ea1ff8401cce48a0042c4ed6f9ce53c7a28044f0cc1bf` |
| Backend profile | `fa3a1064a78f0a3c292e42cee36453e6627366c23e39793dc3db17e9308334f9` |
| Retained tool catalog | `96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771` |

Those retained catalog bytes are copied unchanged from that source's
`docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json`. All twelve tool names and input
schemas remain identical to the prior `371182ce…98c4` default catalog. That
output schema admits the explicit checker method
`independent_scalar_call_supplied_elf_validation`. This method identifies the
worker's scoped validation of a supplied scalar-call ELF; accepting its response
shape does not perform that validation, grant execution authority, or establish
global machine-code safety. The same evidence and assumption references remain
mandatory, and `global_safety_proved` and `execution_authority_granted` remain
false.

These are source and installation identities, not a statement that this source
is deployed or that an older qualification run applies to it. Read the manifest
from the actual installation before setting configuration pins. The example
configuration carries the current default catalog pin and still requires the
operator to supply the installed worker and backend pins. Existing original
operations retain their exact original catalog and owner binding; this update
does not authorize rebinding them. The retained catalogs and the separate
eleven-tool `c703-native-v1` build remain unchanged and reject the scalar-call method.

## Installation and authority

Install the Hepta direct-backend/tool-service candidate on an already configured
Linux execution host. The Python environment must include the dependencies of
that Hepta candidate. With that installation as the current directory, obtain
its actual pins:

```sh
python3 -B -E -s -m hepta.hia_agent_worker --installation-manifest
```

Merge the `hia_worker` object from `config/hia-worker.example.json` into the
existing runtime configuration and replace its host, paths and pins. Its host
must already exist in `hosts`; caller arguments cannot supply an SSH destination,
interpreter, source root, store root or environment. The installation and artifact
capture roots must fit that host's read policy. The private state root requires
read/write authorization and must be disjoint from the source installation.

The worker pin is SHA-256 of canonical compact UTF-8 JSON mapping installed
relative paths to the SHA-256 of their actual bytes. The selected Hepta version's
`hepta.hia_agent_contract.installation_manifest` is the authority for this
inventory. It includes the production `hepta/**/*.py` modules, the complete
`DISCOVERY_FILES` collection, and the explicitly enumerated native-source and
build-resource collections. Packaged `hepta/_data` assets are included through
those resource collections, not mistaken for Python modules. The inventory is
therefore larger than the tool catalog and two introductory language documents;
do not reconstruct its pin from that older subset or from a Git commit ID.

The backend and catalog have separate identities. The adapter passes all three
expected pins on fixed argv; the worker checks them before creating writable
service state and reports actual installed hashes. Native helpers, when selected,
have the additional bundle identity described below. These pins bind the listed
source and resource bytes. They do not attest the Python executable, OS, linker,
system libraries or hardware firmware.

The state root belongs to the configured operator authority and persists across
its sessions. It is not per-ChatGPT-user isolation. HTTP credentials and native
session admission remain the existing runtime's responsibility. Returned artifact
digests and context references do not create execution permission.

Start the existing server normally:

```sh
hepta-runtime mcp --runtime-config /path/to/reviewed-runtime.json
```

The usual authenticated streamable HTTP transport also exposes the same router.
No separate HIA scheduler, HTTP server or command endpoint is introduced.


## Explicit native helper installation

A configured Python worker may execute an administrator-selected bundle of HIA
native helpers. The runtime profile accepts the paired fields
`native_helpers_manifest` and `native_helpers_sha256`. The manifest path must be
absolute, fit the host read policy, and remain outside the mutable worker state
root. The digest is lowercase SHA-256 of the exact bundle bytes. Both fields are
omitted when no bundle is selected; absent fields do not introduce JSON nulls or
change an otherwise identical legacy profile identity.

The bundle has exactly these top-level fields:

| Field | Required value |
| --- | --- |
| `schema` | `hepta.hia.native-helpers.v1` |
| `target` | `linux-x86_64-lp64` |
| `abi` | `hia-byte-six-argument-v1` |
| `helpers` | Entries with `selector`, `manifest_path`, and `manifest_sha256` |

Each selector must be in the installed worker's explicit allowlist. Each entry
pins the exact existing helper manifest, whose source, image and ABI are checked
before entering the service. An entry path may be absolute or relative to the
bundle parent, without parent traversal. Installed bundle, manifest and image
files must satisfy the worker's ownership, mode and single-link checks.

Obtain the installation identities with the same explicit selection that the
runtime will use:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --native-helpers-manifest /srv/hepta-install/native-helpers.json \
  --expected-native-helpers-sha256 ACTUAL_LOWERCASE_BUNDLE_SHA256
```

Keep the returned worker, backend and catalog pins, and add the same manifest
path and returned `native_helpers_sha256` to the `hia_worker` object. The adapter
passes the selection through fixed argv; a tool caller cannot select a helper,
override its pin, or add a `HEPTA_HIA_*` environment variable. Changing this
selection changes the full profile and request body. A mutation retains its
original tool/key owner identity and therefore conflicts with a changed body.

A terminal worker report must include exactly the selected optional helper
digest. Scoped checker receipts bind the same installation, including that
digest when present. The separate required `checker.native_selection_sha256`
identifies the checker's actual native selection and is not the bundle digest.
Neither digest alone establishes machine-code execution or universal compiler
correctness.

The worker's JSON protocol, request journal, persistence and Python adapter
remain hosted. The first integration selection exercises the
`HEPTA_HIA_AGENT_IDENTITY_MANIFEST` scalar guard and real emitted workload images;
it does not claim that the entire worker has become native.

## Explicit selfhost object producer

The optional paired `hia_worker` fields `selfhost_compiler_manifest` and
`selfhost_compiler_sha256` select the standalone selfhost compiler instead of
the default direct producer. This selection is separate from the native helper
bundle: enabling a scalar helper does not select a standalone compiler.
`config/hia-worker-selfhost.example.json` illustrates the additional fields.
Omitting both fields keeps the direct producer and omits them from serialized
profile JSON; an otherwise identical profile retains its identity.

The path must be absolute, permitted by the configured host's read policy,
outside protected roots and outside the mutable worker state. The lowercase
digest is SHA-256 of the exact original bytes of the
`hepta.hia.program-selfhost-compiler.v1` manifest, not a hash of a reserialized
document or of the compiler ELF. That manifest separately pins its executable,
source, cold qualification and provenance. The installed worker validates those
producer requirements; a well-formed configuration pin alone is not qualification.

Query installation identities with exactly the selection used by the runtime:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/selfhost-compiler.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256
```

Copy the returned worker, backend and catalog identities into the profile.
`worker_sha256` still identifies the installed source inventory;
`backend_sha256` also binds the selected producer description, including the
manifest, executable and source provenance. The runtime includes the path and
manifest digest in the complete profile and request hashes, and passes both on
fixed argv. Tool arguments cannot choose a compiler, switch producers or supply
these installation fields. A changed selection under an existing mutation key
conflicts with its original owner rather than starting a replacement job.

This first selfhost path admits explicit primitive v8 scalar Core with
`codegen.kind: "canonical"` and `output_kind: "object"` only. A completed result
must report `codegen_backend: "hia-selfhost"` and `linker_used: false`; the runtime
checks that the reported producer matches the configured one. Shared output,
Agent plans, evaluation and adoption are not part of this selfhost slice.
Unsupported requests retain a diagnostic instead of a direct-producer fallback.
The Python worker, JSON protocol, journal and persistence remain hosted.

Object production does not extend the MCP verifier's independent Safe Core
machine-proof range. That existing entry remains the advertised v1 shared-image
profile; a selfhost object or a build receipt does not become an independent
machine proof merely because emission completed.

## Explicit current v9 module producer

The operator can select the current-source module compiler with
`hia_worker.selfhost_module_profile:
"module-built-classic-v9-object-development-v1"`. Both
`selfhost_compiler_manifest` and `selfhost_compiler_sha256` are required and
refer to the exact outer `module-manifest.json` bytes of the
`hepta.audit.current-v9-module-worker-installation.v1` installation. The
existing absolute-path, read-policy, protected-root and mutable-state checks
apply. The installed worker separately validates the closed source inventory,
native images, internal compiler manifest and original build evidence.

Discover the worker identities using the same three fixed selections that
the runtime forwards:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-module-profile module-built-classic-v9-object-development-v1 \
  --selfhost-compiler-manifest /srv/hepta-install/module-manifest.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256
```

Use the returned worker, backend and catalog pins for this installation.
The value is an administrator field and cannot be supplied in tool arguments.
It is omitted from serialized profiles when absent, preserving existing
request identities. Selecting it changes the profile and request digests
while retaining the existing mutation-key conflict and original-job rules.
The frozen v5 module value is not an alias for this current v9 installation.

This producer accepts its declared v8/v9 Core domain and canonical `object`
emission. Completed emission retains `codegen_backend: "hia-selfhost"`,
`linker_used: false`, `native_execution_observed: false` and `adopted: false`.
It excludes helper bundles, other producer selections, Worker releases and
all delivery or execution overrides, including partial configurations.
Evaluation, adoption, rollback and slot observation remain refused for this
profile; an otherwise valid completed report cannot grant those operations.
The separately built `c703-native-v1` contract does not admit this new profile.

The ordinary worker protocol and tool catalog remain unchanged. Actual Rust
MCP delivery requires its own source-bound integration qualification after
the exact Core installation is built. Passing a local worker call does not
establish that qualification or replace the hosted protocol and persistence.

## Current v9 module producer with native Core admission

The distinct operator profile
`module-built-classic-v9-native-core-object-development-v1` composes the
current v9 module producer with the existing HIA primitive Core admission
owner. `selfhost_compiler_manifest` and `selfhost_compiler_sha256` identify
its outer `module-core-manifest.json`, whose schema is
`hepta.audit.current-v9-module-native-core-installation.v1`. The outer
manifest retains the original module installation and its source-built
Core image. It selects exactly one internal helper bundle.

Discover the actual installation using the same worker command as above,
with this new profile and the exact outer composition path and digest.
The returned `native_helpers_sha256` is the hash of the selected internal
`core-helpers.json`. Configure it as the additional operator reply pin
`hia_worker.selfhost_module_native_helpers_sha256`, alongside the returned
worker, backend and catalog identities. This field is mandatory only for
the native Core composition and is refused for every other profile.

The reply pin does not select another helper. Runtime forwards no extra
helper CLI argument; the pinned outer composition determines the only
helper that the worker can select. Separate `native_helpers_manifest` or
`native_helpers_sha256` operator fields remain refused, including partial
selections. Runtime requires the actual internal helper digest in every
worker terminal report, every verification checker installation, and the
proof native-selection identity. Omitted, changed or foreign values refuse
the report instead of discarding the helper field.

Omitting this new selection and reply pin preserves existing serialized
profile bytes and command arguments. Changing the reply pin changes the
original profile and request digests while keeping the mutation key: the
existing original-job rules detect conflicting reuse. Neither field can
be supplied as a public tool argument, and the `c703-native-v1` contract
continues to refuse current v9 module profiles.

The worker records a completed HIA Core entry for the exact canonical
program bytes; a selected manifest or an earlier observation is not a new
admission execution. Durable replay retains the original observation.
The HIA owner checks primitive declarations and bodies. Strict decoding,
normalization, bounded source snapshots, `VerifiedProgram` custody,
process ownership, artifact publication and the worker journal remain
hosted responsibilities.

Emission stays canonical object-only, with no linker, generated-target
execution or adoption. Evaluation, adoption, rollback and slot observation
remain refused. Actual source-bound Core, worker, Rust and ordinary MCP
qualification is required for this composition; the earlier module-only
profile's results do not qualify it.

## Explicit scalar shared producer

The optional administrator field
`hia_worker.selfhost_delivery_profile: "selfhost-scalar-shared-v1"` selects a
separate finite delivery profile with the same pinned compiler manifest and
digest. See `config/hia-worker-selfhost-shared.example.json`. This field is
never a tool argument. The exact value and paired compiler pins are required;
omitting it preserves the canonical object producer and its serialized profile
shape. A changed delivery selection changes the profile and request digests
while retaining the original mutation key and owner conflict rules.

Probe this worker with the same three fixed options the runtime will forward:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/selfhost-compiler.json \
  --selfhost-compiler-sha256 ACTUAL_LOWERCASE_MANIFEST_SHA256 \
  --selfhost-delivery-profile selfhost-scalar-shared-v1
```

Use the resulting installation pins for that selection. This profile accepts
explicit primitive v8 Core with exactly one pure `u8` argument and result,
one straight-line block and at most 64 operations. It has no imports, borrowed
entries, foreign exports or Agent machine plans. The native compiler emits the
actual object; GNU ld links the closed shared image; the independent supplied
byte checker must complete all five obligations before publication. The whole
RAX result, including arbitrary input high bits, is within the stated model.

Discovery exposes the selected backend, validation profile, example and
`selfhost_shared_guide`. The existing `hia_emit` tool accepts canonical
`shared` output for this selection. Completed results identify
`codegen_backend: "hia-selfhost"`,
`selfhost_delivery_profile: "selfhost-scalar-shared-v1"` and
`linker_used: true`. The runtime binds these fields to its configured selection;
the result still has `native_execution_observed: false` and `adopted: false`.

The v3 build receipt retains the actual compiler object, final shared image,
linked receipt and original query artifacts. A subsequent `hia_verify`
request for `lowering_refinement` on that exact native subject runs a fresh
independent check with method
`independent_selfhost_scalar_shared_validation`. Its five retained queries
cover nonvacuity, modeled memory bounds, SysV state, modeled termination and
all-input Core-to-final results. The adapter binds this method to the selected
delivery profile. `encoding_check` remains a separate same-producer comparison.
An exact retry observes the original result and does not become a fresh proof.

The proof depends on the declared Python Core/x86/ELF model, checker, pinned
solver, caller and loader assumptions. It establishes no whole-language
soundness, universal safety, actual loaded-byte observation or whole-worker
self-hosting. Both `hia_evaluate` and `hia_adopt` refuse for this selection.
No installed runtime configuration is updated by enabling this source feature.

The existing hosted joint harness adds
`--selfhost-scalar-shared-producer` alongside its required
`--selfhost-object-producer` control. It preserves the direct/native-helper
scenario and the original public CLI/object/256-input consumer scenario. The
new scenario separately checks real stdio MCP and SSH delivery, the exact
object/final/query bindings, original proof replay and the closed evaluation
and adoption routes. Its source-bound cold, language, transport and cleanup
gates remain required. Unit fixtures or earlier object-only qualification do
not qualify this new source pair.

## Explicit scalar shared execution

The separate administrator field
`hia_worker.selfhost_execution_profile:
"selfhost-scalar-shared-execution-v1"` enables bounded execution for the existing
scalar shared delivery profile. It requires
`selfhost_delivery_profile: "selfhost-scalar-shared-v1"` and both compiler pins.
See `config/hia-worker-selfhost-shared-execution.example.json`. Omitting the
execution field preserves the prior profile bytes and the shared delivery
profile's refusal of evaluation and adoption. It is never a tool argument or an
environment-selected default.

Probe the installed worker with the compiler and delivery options shown above,
plus:

```sh
--selfhost-execution-profile selfhost-scalar-shared-execution-v1
```

Use the installation identities returned for this exact selection. The execution
selection is part of the producer description and backend identity, the complete
runtime profile and the request digest. The fixed worker argv carries it
explicitly. The mutation owner remains the tool and request key, so changing the
selection cannot replace an existing operation under that key.

The admitted language and proof range remains the same pure, one-argument,
one-result `u8` profile. Each load repeats the independent supplied-byte proof,
then binds the sealed image to the complete live RX bytes. Calls observe the
complete RAX result and check the live bytes before and after execution within
the existing child and native-call budgets. These observations add a bounded
loaded-image check; they do not establish whole-language soundness, universal
safety, whole-worker self-hosting or comparative performance.

A completed `hia_evaluate` or `hia_adopt` result must carry the exact
`selfhost_execution_profile` selected by the administrator. Results for an
unselected profile must omit that field. Evaluation still retains the complete
baseline/candidate evidence and does not adopt a candidate. Adoption checks both
immutable execution subjects, their completed evaluation and the expected
generation/epoch; adoption itself executes no program. Future lease loads repeat
the fresh proof and live-image checks. Existing leases and retained rollback
versions keep their own immutable subjects.

Emission and independent verification retain the existing shared delivery and
proof method identities. Selecting execution does not convert emission into an
execution observation or a proof receipt into deployment authority. The hosted
worker, JSON transport and persistence remain Python-backed. Enabling this source
feature does not update an installed runtime configuration.

The hosted joint harness selects this additional scenario with
`--selfhost-scalar-shared-execution`, retaining both its required
`--selfhost-object-producer` and `--selfhost-scalar-shared-producer` controls.
It checks the actual selected installation through stdio MCP and SSH, evaluates
the complete 256-input pair, retains each original execution query, replays the
same adoption operation, and observes held and future leases across rollback.
The fixture permits an unchanged artifact-size result and explicitly leaves
unknown external costs incomplete; it cannot qualify net optimization benefit.
This scenario requires its own fixed-source cold and transport qualification.

## Explicit native scalar leaf plans

The separate administrator delivery selector `selfhost-scalar-leaf-v1` chooses
the HIA-owned v1 leaf producer. It reuses the existing
`selfhost_compiler_manifest` and `selfhost_compiler_sha256` pin fields, but
requires the distinct `hepta.hia.native-scalar-leaf-producer.v1` manifest.
The default object producer and older shared profile do not infer this choice
from a manifest. Crossed delivery/execution pairs are refused. The manifest,
selector and source identity remain part of the full profile/request hash;
the original mutation owner is still the tool and request key.

This path admits primitive v8 Core with one pure `u8` argument and result,
one straight-line block, no imported calls or resources, and at most 64
constant, wrapping arithmetic or bitwise operations. Its Core export name
limit is 128 bytes; the producer's lower-level wire name field has its own
192-byte limit. The Agent supplies a complete v1 register plan for every SSA
value using `r8`, `r9` or `rdx`. Immediate-form v2 plans remain unsupported
by this producer. Hosted request framing does not choose registers or encode
instructions: the selected HIA image admits the frame, checks interference,
and writes the actual instruction and ELF object bytes.

Use the installation manifest returned by the exact operator selection:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --selfhost-compiler-manifest /srv/hepta-install/native-leaf/producer-manifest.json \
  --selfhost-compiler-sha256 MANIFEST_SHA256 \
  --selfhost-delivery-profile selfhost-scalar-leaf-v1
```

The optional `--selfhost-execution-profile selfhost-scalar-leaf-execution-v1`
selects a different backend identity and permits bounded evaluation/adoption.
See `config/hia-worker-selfhost-leaf.example.json` and
`config/hia-worker-selfhost-leaf-execution.example.json`. A default or
delivery-only installation identity must never be used as the execution pin.

The original eleven tool schemas are unchanged by this producer selection. Read the selected discovery
manifest and plan profile, retain the actual plan artifact, and use
`hia_emit.codegen = {"kind":"explicit_scalar_leaf",
"plan_profile": PLAN_PROFILE, "plan": PLAN_ARTIFACT}`. There is no
pre-emission plan-refinement receipt: fresh independent proof must examine the
actual object and final shared ELF before publication. Its proof method is
`independent_selfhost_scalar_leaf_validation` and its artifact layout is
`hia.safe-core.pure-u8-scalar-leaf.elf.x86_64.v1`. The older scalar shared
layout and method are distinct and cannot stand in for this evidence.
GNU ld links the zero-import object; no assembler, LLVM or hosted emitter
fallback is selected.

Only the explicit leaf execution selector enables the bounded lifecycle.
Evaluation observes both immutable Core/plan/object/final subjects. Adoption
does not execute a program. Each later lease invokes a fresh child that repeats
the five supplied-byte obligations, binds the sealed image and full live RX
bytes, observes complete RAX with dirty input high bits, and rechecks the live
image within the original budgets. Held leases retain their generation across
rollback and released leases are refused. These facts do not establish
whole-language soundness, whole-worker self-hosting, global safety or a
performance advantage. Unknown model and discovery costs remain unknown.

The audited joint scenario adds `--selfhost-scalar-leaf-execution` while
requiring all earlier object, shared-delivery and shared-execution scenarios.
It retains the two distinct producer manifests, actual emitted bytes, original
SMT query bytes, exact installation identities and all original outcomes.
Its GitHub-hosted disposable-runner restriction is unchanged. Source/schema
registration and synthetic evidence controls are not actual joint execution
qualification; that evidence belongs to the exact frozen source pair.

## Explicit ARM64 object delivery and native component owners

The administrator can select one finite ARM64 object route with
`hia_worker.hosted_scalar_object_profile`. The worker still runs on the
configured Linux host; the selected object target is independent of that
host's operating system. The example in
`config/hia-worker-arm64-object.example.json` selects the macOS target.

| Administrator target profile | Object target | Format |
| --- | --- | --- |
| `hepta.hia.program.macos-arm64-scalar-object-hosted.v1` | `arm64-apple-macos13` | `MACHO64` |
| `hepta.hia.program.android-arm64-scalar-object-hosted.v1` | `aarch64-linux-android` | `ELF64` |

This route accepts canonical object emission for the discovered finite
primitive-v8 domain: one function and block, up to six unsigned `u8`, `u32`
or `u64` parameters, one result, and at most 64 constant or wrapping
add/subtract/multiply operations. Read the selected backend, target, validation
and example resources before constructing a request. The object target and
component selections never become arguments to the public tools.

Native helpers and every selfhost compiler, leaf, delivery or execution
selection are incompatible with the ARM route. All new operator fields omit
themselves from serialized profiles when absent, preserving the previous
profile shape. They do not change the original SSH configuration or host/path
policy. Runtime accepts no caller-selected installation, interpreter, component
manifest or process authority.

### Installation and explicit native owners

Without an owner profile, the selected producer uses its hosted Python
lowerer and object container. Native owners are an independent operator
selection through `hosted_scalar_object_owner_profile`:

| Owner profile | Required manifest/digest pairs |
| --- | --- |
| Absent | No ARM component fields |
| `hepta.hia.program.arm64-scalar-hia-lowering-object.v1` | `lowering`, `container` |
| `hepta.hia.program.arm64-scalar-hia-lowering-object.v2` | `lowering`, `container`, `core_admission` |
| `hepta.hia.program.arm64-scalar-hia-lowering-object.v3` | `lowering`, `container`, `core_admission`, `json_decode`, `json_canonical`, `packet` |

For each role, the two complete field names are
`hosted_scalar_object_<role>_manifest` and
`hosted_scalar_object_<role>_manifest_sha256`. A path names an ordinary installed
manifest outside mutable worker state and inside the configured host's permitted
read roots. Its digest is the lowercase SHA256 of the original manifest bytes.
The version-specific tuple must be complete; extra roles, partial pairs,
unsupported profiles, protected paths and invalid digests are refused.
Including the target, optional proof selection and thirteen owner-selection
fields gives fifteen operator fields. None appears in the caller schemas.

Build components through the exact installed Hepta source's public builders:
`tools/build_hia_arm64_scalar_lowering.py`,
`tools/build_hia_arm64_object_container.py`, and, as selected,
`tools/build_hia_core_admission.py`, `tools/build_hia_json_decode.py`,
`tools/build_hia_json_canonical.py` and `tools/build_hia_arm64_scalar_packet.py`.
Use that source's successful cold report and original B3 compiler. Every
component retains its source, manifest, image and compile receipts; matching
compiler bytes alone cannot transfer qualification between source versions.

For the hosted target alone, obtain actual installation pins with:

```sh
python3 -B -E -s -m hepta.hia_agent_worker \
  --installation-manifest \
  --hosted-scalar-object-profile hepta.hia.program.macos-arm64-scalar-object-hosted.v1
```

For a native owner, add its exact `--hosted-scalar-object-owner-profile` and
every corresponding `--hosted-scalar-object-<role>-manifest` and
`--hosted-scalar-object-<role>-manifest-sha256` option. Convert underscores in
the role name to hyphens in argv, for example `core-admission`. If the proof
profile below is selected, include it in both this query and the Runtime
configuration. Copy the returned worker, backend and catalog pins together;
an unselected or differently selected backend pin is not interchangeable.
The checked-in example's worker/backend fields deliberately require these
installation observations rather than supplying deployable identities.

Runtime passes the admitted fields on fixed argv and hashes the entire
operator profile into each request. The durable mutation owner remains the
canonical `{tool, key}` pair. Changing a producer, target, manifest or payload
under an existing mutation key therefore cannot silently create a new owner.
Old completed responses and UNKNOWN operations retain their original identity.

The selected HIA components are Linux x86-64 host images. The lowering image
resolves the finite scalar SSA program, assigns its slots and frame, and emits
the complete A64 instruction stream; the container image writes the relocatable
Mach-O or ELF object. V2 adds primitive Core admission. V3 adds explicit raw JSON
decode/canonicalization and scalar packet owners. Their scope is distinct from
the x86-64 scalar leaf producer and its independent LEAF_LAYOUT execution path.

V3 raw intake retains the actual submitted bytes, immutable artifact reference,
stage order, bounds and completed owner observations. Receiving an already
hosted dictionary or Program does not prove that raw JSON owners ran. Likewise,
an owner identity in discovery does not establish an image entry. The public
build receipt records the actual selected component identities, admitted Core,
packet/text/object hashes and source/target binding. Core evidence and raw intake
observations remain separate from machine-refinement and execution claims.

Selected `hia_emit` results use `codegen_backend: "hia-native-arm64"`; the
unselected hosted producer retains `hia-direct`. Results bind the exact owner
profile, target and object format. The original selfhost shared and leaf results
retain `hia-selfhost` and their own delivery/execution markers. Runtime refuses
cross-profile success markers and unselected proof methods. It also refuses
completed ARM evaluation, adoption or rollback responses. ARM delivery does not
link, load, execute or activate the target object.

### Independent supplied-object proof

An administrator can additionally select
`hosted_scalar_object_proof_profile` with the sole admitted value
`hepta.hia.arm64-scalar-supplied-object-semantics.v1`. It requires one of the
two ARM target profiles and works with the hosted producer or a complete
native-owner selection. Omission retains Core-only verification. To obtain
installation pins, use the fixed worker argument
`--hosted-scalar-object-proof-profile` with that exact value.

Core admission uses a Core subject. After emission, the separately selected
machine proof accepts exactly `claims: ["lowering_refinement"]` and a
`native_artifact` subject with the actual object, original build receipt and
selected backend profile. It uses method
`arm64-scalar-supplied-object-smt-v1` and checker
`hepta.hia_arm64_object_validation._validate`. The existing shared and leaf
checker methods remain distinct entries in the same closed catalog.

The proof owns one finite CLI/worker observation, binds the original Core and
supplied object bytes, and retains five model obligations: satisfiable caller
preconditions, accesses to owned initialized stack bytes, preserved integer
callee state and stack pointer, return to the restored link register, and the
complete zero-extended `x0` result. The selected checker identifies Z3 4.15.4,
its binding and library, complete query bytes, source inventory and original
termination. Runtime checks the selection and report binding; it does not run
another solver to validate a worker response or a completed replay.

The owned proof retains its original 15,000 ms and 16 MiB bounds. Unknown,
refuted, unsupported, late or incomplete evidence cannot satisfy a required
proof. Global safety and execution authority remain false. This finite model
does not establish a complete hardware ISA theorem, linked-image equivalence,
loaded code mapping, FP/SIMD preservation or ARM target execution.

### Combined qualification

The audited harness retains every existing direct/helper, selfhost object,
shared proof, shared execution and native leaf execution scenario. Five
explicit ARM flags add, in order, both hosted Core-only targets, both installed
supplied-object proofs, and v1/v2/v3 owner scenarios with Core-only and explicit
proof selections. Each later ARM flag requires the preceding scenarios. The
workflow retains its original time limit; it does not replace a parent result
with a combined-source claim.

The harness builds and inspects an actual source distribution and wheel,
checks the installed implementation and resources against the selected source,
builds the required component manifests from the same cold B3, and runs the
actual Rust stdio MCP router and disposable loopback SSH worker. It retains
original raw proof files, source/component identities, worker inventories,
same-key replay and refusal controls. Each setup phase, context, worker,
proof and cleanup retains its own existing bound. No ARM object is executed
by these integration scenarios.

The x86-64 leaf lifecycle keeps its original 120,000 ms context budget. Only
independent export of already retained evidence follows its business
operations; worker admission, exact proof/subject pairing, cost checks and
slot comparison still precede adoption. All later original proof, RX mapping,
full-register, lease, replay and release checks remain required before the
harness can report PASS. The original reviewed `02c390` catalog controls and
current checker controls remain separate from the actual tools/list and
native integration gates.

Source controls and prior per-branch observations do not qualify the combined
Runtime/Hepta pair. Its exact-source and prospective full gates, fresh matching
cold report, producer manifests and real hosted MCP/SSH results remain attached
to the new frozen pair and their original job records. Existing production
workers and earlier queued qualification jobs are not changed by this source
integration.


## Discovery and use

Call `hia_describe` with `{"section":"manifest"}`. Read its returned resources
with `hia_read`, or use `resources/read` with the exact issued `hia://` URI.
The remaining tools are `hia_artifact`, `hia_context`, `hia_inspect`,
`hia_candidate`, `hia_verify`, `hia_emit`, `hia_evaluate`, `hia_adopt` and
`hia_rollback`. The catalog supplies their exact arguments and result shapes.

### Read-only capability decision for LAN and phone clients

Discovery describes one administrator-selected installation. Tool schemas do
not enumerate installed targets or grant execution on a phone. The following
flow uses existing tools and resources; each call still uses the ordinary
process owner described under durable execution.

1. Complete `hia_describe({"section":"manifest"})` and retain its
   `result.catalog_sha256` and full `result.manifest` artifact reference.
   An accepted operation is still pending, not a discovery result.
2. Call `hia_read` with that catalog digest and the issued
   `artifact: {id, sha256, uri}`. Follow `next_cursor` with the same
   reference until it is null. Encode each UTF-8 page as UTF-8, or decode
   each base64 page separately, then concatenate the bytes in page order.
   Check the complete bytes against the artifact SHA-256 before parsing JSON.
   Do not hash a reserialized JSON document or infer a complete document
   from the first page.
3. Read the manifest's `profile_manifests.target`, `.backend`,
   `.compiler` and `.validation` with the same procedure. Keep the
   corresponding `profiles` references for later requests. These are
   issued identities, not labels from which new references can be invented.
4. Bind the decision to this manifest and catalog digest. A changed
   installation, failed read, unknown result or mismatched identity leaves
   the decision unresolved; it does not select another host or backend.

The paths below are inside the decoded resources, not extra tool arguments.

| Decision input | Published JSON fields |
| --- | --- |
| Target ISA, OS and ABI | Target profile: `triple`, `isa`, `operating_system`, `abi` and `features` |
| Permitted artifact kinds and finite input domain | Backend profile: `target`, `output_kinds`, `object_format`, `core_schemas`, `opcodes` and its declared limits |
| Execution scope when explicitly declared | Backend profile: `evaluate_supported`, `adopt_supported`, `rollback_supported` and `slot_invocation_supported`; manifest: `consumer_api` |
| Installation pairing | Manifest: `installation.worker_sha256`, `installation.backend_sha256`, `installation.catalog_sha256` and `installation.native_helpers_sha256` when present |
| Proof scope | Validation profile: `supported_claims`, `supported_subjects` and the selected independent-refinement description |

Fields vary by installed profile. An absent field remains undeclared; do not
supply a permissive default. In particular, the direct backend does not declare
every `output_kinds` or execution flag listed above. Use its actual catalog,
context and selected profile contract. The manifest's `consumer_api` text is
descriptive, not an additional machine-readable authorization flag.

For the explicit Android and macOS ARM64 object profiles, the target profile
identifies AArch64 and the backend declares `output_kinds: ["object"]`,
`ELF64` or `MACHO64`, and false evaluate/adopt/rollback flags. The callable
scope is the selected finite object pipeline and its declared proofs; it does
not include phone execution, slots or deployment. The Typed Linux x86-64
profile instead declares `["executable"]` but still disables evaluation,
adoption, rollback and slot invocation. Executable bytes alone do not enable
an execution consumer. A Linux x86-64 target is not an Android target.

The installation digests bind actual installed source and resource bytes;
they are not a Hepta Git revision or hardware attestation. The runtime checks
its compiled catalog and the configured worker/backend/catalog pins. Preserve
all returned installation identities rather than substituting a CI source pin,
an ARM component receipt or another catalog's qualification. The separate
[C703 build contract](HIA_C703_BUILD_CONTRACT_PROFILE.md) remains a build-time
selection, not a discovery argument.

Host selection is administrator configuration. `host_list` and
`effective_config` expose configured host capabilities, not an HIA target
selector or proof that a device is reachable or ABI-compatible.
`effective_config` intentionally omits private paths and configuration
digests. A separately requested `hardware_snapshot` is an observation, not
permission to run HIA there. No public HIA argument changes the configured
worker host, interpreter, installation or producer. Passing another
`backend_profile` to discovery cannot install or activate it; the current
service rejects an unavailable profile. Existing catalog, target, permission
and execution refusals remain authoritative.

`hia_artifact` accepts bounded UTF-8 text. Path capture accepts an absolute path
on the configured worker, or the corresponding registered SSH URI. It uses the
runtime path resolver and refuses foreign hosts, explicit user/port overrides,
relative controller paths, traversal and paths outside the worker artifact roots.
The worker captures a bounded stable regular-file snapshot. No caller path is
used as an executable or output location.

`hia_emit` calls the administrator-selected producer. The legacy Hepta CLI
`hia emit` command is a different command and is not used by this integration. Object
emission, optional linking, native evaluation and adoption have distinct receipts.
Core admission, behavioral equivalence, lowering validation, encoding checks and
measured benefit remain separate claims. Unsupported proof domains stay explicit.

## Durable execution and recovery

Every call is submitted to the existing native process owner with fixed argv and
bounded JSON stdin. Mutation identity binds the tool and caller's `request_key`;
changing payload or installation under that same key conflicts with the existing
owner binding. Read-only calls use a stable digest of their complete arguments and
profile. Original path spelling is additionally bound before normalization.

The adapter first observes the original request. For a new request it uses
`native::execute_or_observe_with_entry`, whose locked owner path never relaunches
an already bound uncertain job, including a concurrent first-call race. The
existing process-group supervisor owns timeout, logs and cancellation.

An initial response may have `status: "accepted"` with its original host/job
identity. Repeat the same HIA tool and unchanged arguments to observe that job and
receive the typed terminal result. `process_status`, `process_read`,
`process_wait` and `process_cancel` remain available through the runtime. A raw
exit code or stdout read is not a validated HIA result.

A terminal result requires the native owner's durable complete-output witness
and a report matching tool, canonical request, profile, source bundle, backend
and catalog. The adapter also checks result subjects and actual output schema.
Missing, truncated, changed or failed worker reports produce `unknown` with the
original operation. Cancellation acknowledgement is not completion. A protocol
error before a job identity can be recovered tells the caller to retain the tool,
request key and arguments; it does not authorize a replacement execution.

`resources/read` uses the same owner and typed validation with a private URI lookup
operation. A pending resource read returns the original operation in error data;
repeat the same URI or use `hia_read`. Resource text is a bounded JSON page with
artifact identity, encoding, content and continuation cursor. Pagination uses
`hia_read` with the original immutable reference.

## Catalog consumers and qualification

`deploy/contracts/hepta-hia-agent-native-v1.json` is the explicit twelve-tool
family contract, with every operation annotation and both schemas preserved.
Catalog readback compares typed canonical JSON, including nested schema values;
JSON booleans cannot be substituted with numerically equal integers. The
independent in-memory tool index is checked by the same typed identity rule.
Regenerate and compare it to a captured actual `tools/list` response with:

```sh
python3 deploy/hia_mcp_catalog.py \
  --native-tools /path/to/actual-tools-list.json \
  --output deploy/contracts/hepta-hia-agent-native-v1.json
```

The capture must contain the complete listing. A `tools/list` result carrying
`nextCursor` is a partial observation and is refused, even if its current page
contains all expected HIA tools in the selected build family. Collect every page before verification
and supply the combined tool array; preserve the original responses separately.
The offline checker does not fetch subsequent pages or establish their custody.

The existing private full-operator facade verifies its entire upstream tool list;
its deployment must pin the complete catalog of the configured server. The
HIA-only family contract is not a replacement for that whole-server pin. The
separate public gateway's reviewed v4 policy is not changed by this source
integration. Adding this file does not deploy a service or change a gateway's
allowlist.

Regression coverage includes argument/subject constraints, u64 generations,
unchanged-request ownership, changed-source conflicts, root and host admission,
report forgery and omitted-output rejection, native-only emission flags, and the
serialized size of maximally escaped read pages. Runtime build/lint/test results
and actual SSH/MCP lifecycle evidence belong to the accompanying qualification
record; source registration alone does not assert those results.

The `HIA native helper contract` workflow independently checks provider/schema
controls with and without the remote-filesystem feature. The `HIA common
candidate native integration` workflow freezes a Hepta commit and the exact
Runtime commit, retains the original cold and language reports, and builds the
identity image only from the successful cold B3 compiler. Its cold qualification
and cleanup budgets remain 180 and 3 seconds.

The candidate workflows freeze a reviewed Hepta source SHA in their checked-in
workflow files. The synchronized catalog additionally describes the separate
native leaf plan and execution profiles; a later merge commit does not silently
replace the selected source or producer manifest. The common lane retains its direct/native-helper
scenario. The `HIA audited candidate native integration` lane additionally passes
`--selfhost-object-producer`, `--selfhost-scalar-shared-producer`,
`--selfhost-scalar-shared-execution`, `--selfhost-scalar-leaf-execution`,
`--hosted-arm64-objects`, `--hosted-arm64-object-proofs`,
`--hosted-arm64-native-owners`, `--hosted-arm64-native-core-owners` and
`--hosted-arm64-native-json-core-owners` to the same disposable hosted harness. Its Runtime source is the exact
pull-request head or push commit recorded by the workflow. It runs for relevant
changes pushed to `main` or the
audited-candidate branches, and for relevant pull requests. Its path filters
include all Runtime source and dependency inputs, plus the catalog consumers
and integration harness. Shared process ownership, transport and output
observation can change HIA behavior without changing a `hia_*` file; those
changes must still exercise the actual MCP/SSH/native lifecycle. A successful
run qualifies the recorded Runtime commit with the frozen Hepta commit. It does
not qualify the latest Hepta main, update the producer pin, or deploy a worker.
Changing that pin requires a separately reviewed producer/source pair.

The audited lane selects Hepta `58062c5f39e73b652f1979e979e4a7908203dcc6`
(tree `308d61456d9765d0cf095b9001f0f3b813edab7d`). This source combines the
narrow disposable-child I/O change with main
`a860309959ca8a37475ec9b239ac566687b0a826`, preserving that main's public
backend discovery, assembly CLI and final NDU qualification-budget repairs.
The product changes relative to that main are the same child I/O functions,
five focused controls, and the normal author's regenerated support contract.
Execution, seals, ABI, trap handling and the outer 180+3-second cold limit are
unchanged by the I/O change.

[The original source-control run](https://github.com/TrillionniumFoundation/Hepta/actions/runs/49481836888)
completed five I/O and 48 original source/VM controls with zero skips, plus
the normal support-contract writer and check. Its
[complete original evidence](https://github.com/TrillionniumFoundation/Hepta/tree/4bbdd56fb19bb3ed8033a79e8ba7a08fbb17a985/docs/audit/evidence/current-main-io-source-58062c-38b4)
retains all 37 artifact members, full source/physical maps and original owners.
The generated contract changed only the two modified source-file hashes.
These source controls do not qualify the new Runtime/Hepta pair.

The same frozen Hepta source then completed its single original
[standalone cold run](https://github.com/TrillionniumFoundation/Hepta/actions/runs/49484996190)
in 142.935062192 seconds under the original 180+3-second budget and two workers.
All 11 cold checks, 5149 inner checks and 38 phases passed; B1, B2 and B3
were byte-identical, with the original modified-source fixed point retained.
The complete support contract contains 1142 source-identity entries; all were
retained in the 1143-file export including that contract. The full source and
physical maps were unchanged. Its
[original reports and complete archive readback](https://github.com/TrillionniumFoundation/Hepta/tree/0ac4bbe8ea7ad67437c589dfefb85dedb5a5d894/docs/audit/evidence/current-main-io-cold-58062c-38b4)
bind this result to that one source and run. This standalone result does not
qualify the newly selected Runtime pair; the audited lane must construct and
observe its own cold/B3 and complete all following stages.

Runtime PR 471's prior `19a1453e` pair completed its own audited and exact/
prospective Rust runs and merged as
`7616e33b9aab8deca1caa2182f1902400822f2bd`. Its
[original reports and merge identity](https://github.com/TrillionniumFoundation/hepta-runtime/tree/42c936f0b6000c87bf7f121ccd90e7941b9654d9/docs/audit/evidence/runtime-pr471-rust-and-merge-38b4)
remain attached to that source pair. The newly selected `58062c5f` requires
its own cold/B3, language, Typed and actual MCP/SSH/native observations.
No previous reports, installed images, elapsed times or qualification are
transferred. Updating the pin does not deploy a worker.

The previous audited pin selected Hepta `19a1453e6b3c06feafd3def2b02bdb4302030d59`
(tree `917cc7e4328d8b85398cc3a306a66d098f73ec8d`). This successor of
`dafd797f12c3175241d5977166a243db51b2cea7` changes four disposable-child file
operations, adds five focused controls, and includes the unchanged normal
author's regenerated source contract. Execution, limits, seals, ABI and trap
handling remain unchanged. The I/O equivalence scope is the fixed private caller
and its resolved paths. The common lane retains its separate
`208aaa493ddcb8f29aa8d2e64afe989eec9fd631` pin.

The original Runtime `70ff5927b1605cef632ea5c15c2bd6847a2d4886` / `dafd797`
[post-merge cold timeout](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/49418260662)
remains a failed result. The successor's
[source controls](https://github.com/TrillionniumFoundation/Hepta/actions/runs/49456355668)
and [standalone cold](https://github.com/TrillionniumFoundation/Hepta/actions/runs/49458292500)
passed. The latter retained 180-second qualification, 3-second cleanup and two
workers: 98.823593134 seconds, all 38 phases and 5,049 inner checks complete.
That whole-attempt result does not assign the entire timing change to file I/O.

The audited workflow must generate its own matching cold report and B3, then
complete the original language, Typed installed/Agent and actual MCP/SSH/native
stages for the new exact source pair. It does not reuse the standalone attempt's
reports, images or installation. The harness retains full Git/source-contract
binding and exact catalog equality. Hepta `19a1453e` and this Runtime contain the
same 330,970-byte catalog, SHA-256
`ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29`.
A standalone cold pass does not qualify those later stages or activate a worker.

Both lanes also retain the original three runtime catalog controls: accepting
the reviewed catalog, refusing a missing operation annotation, and refusing
catalog drift. They execute these fixtures against the original checker from
`02c390876d4681ddfb90bb9dd6269bbf4e6f6419` and the current Runtime checker,
retaining both source hashes and the exact common catalog digest. This external
record complements the frozen Hepta schema report without rewriting its
design-time `not_run` observation. Actual Rust `tools/list` comparison and
native execution remain separate checks.

The added selfhost scenario builds the standalone compiler with the admitted B3
and that run's original matching cold report, then queries its actual installation
with the same manifest selection used in the Runtime profile. It opens the real
Rust stdio router and SSH worker with separate private state, reads the selected
producer's discovery example, and calls context, candidate, Core admission,
canonical object emission and same-producer encoding verification through MCP.
It retains the actual object and checks the build.v2 receipt against the compiler
manifest, executable, cold identity and backend pin. A source-admitted child then
enters the public `hia build --backend selfhost` CLI with that same manifest and
requires byte-identical object output. The harness links the exact MCP-returned
object to a small C caller and executes all 256 u8 inputs of the reviewed discovery
identity example in a separate process, retaining every expected and actual
result, the object and executable hashes, and command outputs. Linking belongs
to this explicit test consumer; this selected object profile remains object-only with
`linker_used: false`. CLI observation is bounded by 45 seconds, with the producer's
original 30-second build limit unchanged; C linking and execution are bounded by
20 and 5 seconds. Commands use the admitted source's bounded capture, which
retains a non-reaped leader until its one process-group cleanup attempt, bounds
both streams and records any capture or cleanup failure. This is process
lifetime control, without claiming containment of detached descendants. This
is a finite ABI execution check, not a performance result
or independent machine-refinement proof. It does not replace any
direct/helper scenario or relax the 180+3-second cold budget, 45-minute job limit,
source checks, hosted-runner restriction or SSH lifecycle. This scenario qualifies
neither selfhost shared/evaluate/adopt routes nor independent machine refinement.

Earlier [common run 48862502257](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48862502257)
and [audited run 48862502129](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48862502129)
completed successfully on 2026-12-11 for Runtime
`6774115f7563ec69d32bd4ee0d83eb5119c2ddf0` and Hepta
`89028d51093ad1f2aa4010bda62d7ae2c4285cb6`. Their original reports retain the
object control and finite scalar shared observations for that exact pair.

The subsequent Runtime `b927111f0c2086d5c7a2ac2ff8b10b9d35732b1f` / Hepta
`1775befa43cdb540e5083e4201cb906ad9ad28e8` pair completed its common, audited,
provider and full exact/prospective Runtime gates. Its
[retained full qualification](https://github.com/TrillionniumFoundation/hepta-runtime/blob/2d84698b51b5204a5db6e778e50c47d5f832e64c/docs/audit/2026-12-11-hia-b927-1775/full-ci.json)
preserves the exact sources and original job identities. That profile compiled
and proved scalar shared images while continuing to refuse shared evaluation
and adoption. The current explicit execution successor requires fresh cold,
language and actual MCP/SSH/native qualification with its accompanying Runtime
commit; earlier results do not qualify it or activate a production worker.

The previous common pin `914bba13ff5a34ce9e0f8c9a34321254bfa4fb1d` and audited
pin `bbc149b477c379b207d689437dd18d5567d5c748` remain attached to their historical
Runtime commits and run records. They cannot qualify the expanded current
catalog. In particular, [run 48762495491](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48762495491)
completed successfully on 2026-12-11 for Runtime
`29321e368e8c8a0a3a4c8c18fdc16f5e4129ec65` and the frozen `bbc149` producer;
that run did not exercise this new selfhost-object scenario.

Historical [run 48755853186](https://github.com/TrillionniumFoundation/hepta-runtime/actions/runs/48755853186)
completed successfully on 2026-12-11 with Runtime
`6c75846f2e60eec0dbd6e2e254d2157ae8bb79cc` and Hepta
`fb52a84da2fab2687c1d08077c4a95dc72610e77`. That result remains evidence for
that older frozen pair. The newly selected Hepta revision requires fresh cold,
language and real MCP/SSH/native qualification against its accompanying exact
Runtime commit; earlier cold reports or installation observations cannot be
borrowed across source identities. Updating the pin is not a passing result or
a production deployment.

The joint harness uses a disposable GitHub-hosted runner, real loopback OpenSSH,
the existing durable process owner, and actual stdio MCP. It checks exact
request/profile/report bindings, the eleven-tool scripted loop, retained native
lease consumption across rollback, release rejection, restart replay without a
second job, and an intentionally wrong helper pin that remains UNKNOWN under
the same original job across restart. It preserves raw tool calls and owner
observations. Private SSH keys remain outside uploaded evidence. A missing or
failed stage is HOLD; source registration, a native build receipt, and passing
provider tests cannot substitute for this execution evidence.

The original B04 pair (Runtime `26cc5c6bd983fe8ddcf3f8711393aa16fe6a0e98`,
Hepta `7486880f39d0b422bf724475ac9d61ed9ebdc82b`) completed all six original
first-attempt workflows. Its actual Runtime merge `13867ae583a924c8b969216fb89fe423967b6cda`
shares the tested tree. The immutable terminal record is
[the original CI evidence](https://github.com/TrillionniumFoundation/hepta-runtime/tree/2faa24dd60fd99df9b274ee7214af51f02bb5122/docs/audit/2026-12-13-hia-b04-original-ci-terminal-26cc-748).
Those results are historical source-bound evidence and do not qualify the new
leaf profile or any changed Runtime/Hepta pair.

## Explicit native slot-status qualification

Pass `--native-slot-status` to the joint MCP/SSH harness for the added scene.
This flag retains the original identity-only installation and eleven-tool loop.
It then constructs a separate controller, remote owner, worker state and
consumer, using an explicitly pinned identity/journal/slot-ledger bundle built
from the same admitted source-complete cold B3. Original cold and cleanup
budgets remain 180 and 3 seconds; the existing real GitHub-hosted disposable
OpenSSH guard and worker/transport deadlines are unchanged.

The scene requires actual journal ordinal 13 and slot-ledger opcode 2, each
bound to the independent compiled manifest and image bytes. A selected bundle
hash without both returned entry records is insufficient. It retains missing,
held-before-rollback, held-after-rollback and released snapshots; same-key replay,
fresh-key observation, changed-argument conflict and Runtime restart are checked
against the original native owner records. Each fresh observation's full worker
stdout, successful terminal owner and exact request/profile/bundle binding are
retained. Equal slot-receipt hashes are allowed when the observed state is equal;
they cannot substitute for distinct fresh owners or the changed-state checks.

The new source pair must explicitly enable the flag in its qualification
workflow. Earlier eleven-tool or identity-only passes remain evidence for their
own sources and scopes. Source tests in
`tests/test_hia_slot_status_mcp_integration.py` exercise hostile data and refusal
controls without executing their synthetic images; passing them does not
qualify the actual native MCP scene or deploy a worker.

The retained 451,356-byte `b23e18…5bee` catalog remains a closed view for
observing its complete original owners. The current catalog adds the explicitly
selected v4 ARM64 position-aware output profile; the retained v3 ARM producer
qualification keeps its original six owners, inputs, limits and consumers.
Neither source selection inherits an earlier execution result.

## Explicit independent M3 source pair

The retained M3 qualification selects Runtime
529d2c1d53226b6670feed6e841ea777924a68cb and Core
cc9c4ec0951037cf42123b6fa5330b38af5534c4. Its source-pair bytes are preserved
in config/hia-m3-cc9-source-pair.json. The independent
hia-m3-generational-source-pair.yml workflow checks those original bytes
after checking out the exact Runtime, then runs the original 60-minute chain:
all 19 generation stages and 175 calls, the controlled 16-call interruption,
fresh 16-call installation, actual Worker objects and original Rust MCP
observer. Every original catalog, source, owner, recovery and refusal check
remains in that chain. Its record identifies both the dispatcher commit and
the different Runtime commit actually built and invoked.

The current source pair selects Core b0a7ad3ff2c01f1f68e4b03461c470bca355343b
and catalog 12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd.
The complete original Core language registry is retained in
src/mcp/hia_core_language_registry.json. Its module_build_profiles declaration
drives the five current module source capabilities reported by effective_config
and checked at fresh administrator selection. scripts/sync_hia_module_sources.py
checks the full immutable Core checkout, both source-pair declarations, the
original registry bytes, and the complete Runtime selector domain before copying
that document. A missing, altered or mismatched projection fails closed.

All five selectors remain explicit development profiles. Source availability
does not verify an installed compiler, probe a target, qualify a release, or
grant execution authority. Original operator mode, manifest pins, immutable
paths, internal-helper bindings and object-only effect refusals still apply.
The C703 build contract continues to refuse these current v9 selections.
Retained owner observation keeps its original catalogue and source bindings;
a retained view cannot introduce a new module selection.

The independent cc9 and d0be workflows retain their original source pairs and
receipts. They do not qualify this selected source pair. The current-module workflow
must produce new matching generation, installation, Worker and MCP evidence.
Likewise the explicit NativeRead installation and evidence domain for business
Core826 remains a retained source domain. Pairing this Runtime with the current
Core does not relabel that installation or its helper-author/seed provenance.

For `classic-v9-native-core`, the original registry also carries the closed
v1 and v2 source-count declarations. Its current build arguments explicitly
select `--source-count-contract module-and-cold-source-domains-v2`. The module
member bound remains 2048. The complete cold source domain and the separate
generated support contract remain captured under the original source-map,
manifest and per-file byte limits. Other profile rows do not acquire these
fields. These are source declarations and grant no execution qualification.

## Explicit NativeRead source domains

NativeRead has its own `hia_native_read` configuration and cannot be selected
together with `hia_worker`. The declared profile
`linux-x86_64-native-read-word-declared-operator-snapshot-v2` requires an
operator-pinned `selection.evidence_domain` locator with an absolute path and
SHA-256. The original word snapshot profile keeps its existing closed source
domains and refuses this additional field.

The declaration is independent authority supplied by the operator. Subject
bytes and the three installation, capsule and ordinary-Read reports must agree
with its complete Core commit/tree, original snapshot, source count, six
producer-source identities and closed report schemas/profiles. Rehashing a
report or renaming its namespace cannot supply that authority. The retained
owner stores the original captured declaration bytes and selected pin; later
observation cannot replace them from the current mutable configuration.

The declared authoring package lives under
`hia/authoring/native_read_declared_v1/` in this Runtime repository. Its 58
algorithm/template members and two fixed bootstrap modules have an explicit
mapping to complete Runtime Git source rows. Their logical experiment prefix
is relative to the package root, not the repository root. The independent
official Core remains a separate complete source tree. Both bootstrap modules
are checked against the caller-pinned Runtime rows and tree before the captured
context source is compiled.

The nine predecessor metadata slots are external phase inputs. A separate
pinned manifest binds each phase to the same Core, Runtime and package mapping;
generated outputs stay outside both source roots. Missing phase inputs, mixed
source identities and changed original files are refused. This avoids embedding
a future Runtime commit into its own source.

The fixed helper entry uses its declared-domain mode and v3 configuration and
ledger-helper messages. The original terminal proof/request/result wire remains
v2, with the original owner, time, output, descriptor and cleanup requirements.
These source contracts do not establish a new native installation, an ordinary
Read/reopen result, a qualified release or whole-Worker replacement. Original
c245 and Core826 observations retain their complete original source domains.

## Explicit hosted scalar module object (administrator-only)

The two new profiles use the separate `hosted_scalar_module_object_profile` configuration field and `--hosted-scalar-module-object-profile` Worker selector. The previous exact a052 catalog is retained only as a historical observation view. The direct hosted module selector excludes all legacy ARM scalar/native owners, helpers, release/terminal, workspace, selfhost and execution overrides. It supports Core-only verification and canonical multi-export object emission with mandatory independent supplied-object validation, not evaluation, adoption, rollback, slots, or target execution. The original ordinary MCP provider must verify the selected profile, target and exact receipt identity. A configuration or source test is not installed/native qualification.

## Explicit hosted x86-64 leaf module plan (administrator-only)

The exact current source pair adds one closed configuration selector
`hosted_x64_scalar_leaf_module_plan_profile` with the literal
`hepta.hia.program.x86_64-scalar-leaf-module-hosted.v1` and the exact Worker
argument `--hosted-x64-scalar-leaf-module-plan-profile`. It is exclusive with
all former providers, native helpers/transports, release, workspace, proof and
execution overrides. It cannot be selected by a public tool argument.
The current f8db catalog preserves all older request branches, existing
ARM module and legacy result schemas, and retains the complete previous
6b30 catalog as an observation-only contract for original historical owners.

The ordinary Runtime MCP request scope admits Core-only verification (one
claim, no base), a compile-only context without baseline, and a separate
`hia_emit.codegen.kind=explicit_x64_scalar_leaf_module_plan` with object output,
one exact Core receipt, the issued plan profile and plan artifact. The Worker
owns the complete supplied-byte proof and all-public-export validation before
publication. Runtime binds original producer/request/catalog identities and
requires the exact selected marker, x86-64 ELF64 target, mandatory supplied-object
validation and false execution/linker/adoption flags; unsupported scope is
refused before a new Worker job. This route does not reinterpret old plans or
enable evaluate/adopt/rollback/slot authority. The new independent MCP harness
reuses the verified original disposable SSH client config and tests ordinary
object delivery, incorrect second body refusal and durable replay. No source
check or build alone confers a native/installed or production qualification.
