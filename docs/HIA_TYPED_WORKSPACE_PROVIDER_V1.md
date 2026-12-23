# Typed workspace delivery through Runtime

Runtime exposes an optional compile-only Typed profile through the current
twelve-tool catalog, including `hia_slot_status`. Its two explicit import
formats are `core-workspace-json.v1` and `module-workspace-json.v1`.
An administrator selects the installed HIA graph, module object and ELF linker
owners; callers then discover their actual formats and use the ordinary tools.

The exact source pairing and default installation pins are recorded in
[the source-pair contract](HIA_SOURCE_PAIR_INTEGRATION.md). A source contract,
unit test or separately generated ELF does not qualify an installed
composition. Each qualified result must retain its exact Hepta and Runtime
commits, runtime binary, three owner manifests and complete original report.

## Administrator selection

The profile is `hepta.hia.agent.typed-scalar-workspace-elf.v1`.
Runtime forwards these seven administrator fields to the existing Worker:

| Runtime configuration field | Fixed Worker argument |
| --- | --- |
| `typed_scalar_workspace_profile` | `--typed-scalar-workspace-profile` |
| `typed_scalar_workspace_graph_manifest` | `--typed-scalar-workspace-graph-manifest` |
| `typed_scalar_workspace_graph_manifest_sha256` | `--typed-scalar-workspace-graph-manifest-sha256` |
| `typed_scalar_workspace_object_manifest` | `--typed-scalar-workspace-object-manifest` |
| `typed_scalar_workspace_object_manifest_sha256` | `--typed-scalar-workspace-object-manifest-sha256` |
| `typed_scalar_workspace_linker_manifest` | `--typed-scalar-workspace-linker-manifest` |
| `typed_scalar_workspace_linker_manifest_sha256` | `--typed-scalar-workspace-linker-manifest-sha256` |

All seven must be present together or omitted together. The three manifest
paths must be distinct, absolute, normal paths permitted by the existing host
read policy, outside protected roots and the mutable HIA state directory.
Digests are exact lowercase SHA-256 values. The Worker validates the actual
owner composition, current source and common compiler identity.

This selection remains exclusive with the independent helper bundle,
selfhost compiler, delivery, execution and Worker-release profiles. It does
not change permitted roots, process limits or host write/execute policy.
Public tool arguments cannot supply administrator fields. Omitted or null
fields serialize away; `deny_unknown_fields` continues to reject unsupported
configuration. The Typed target is explicitly
`x86_64-unknown-linux-gnu`, with `elf` executable output.

## Discovery and caller route

The selected backend and producer both advertise the complete
`candidate_import_formats` list. The selected frontend must advertise the
same list and the declared module wrapper. The integration client checks this
before freezing a context: a frontend that omits the selected module import
is a discovery failure even if a later direct request could succeed.

A caller retains the original workspace with `hia_artifact`, creates the
discovered compile-only context with its declared entry, and imports the
artifact through `hia_candidate`. The declared module format checks its
interfaces and deterministically projects the legacy graph input. Hepta
retains the original module workspace, projected graph input, canonical Core
and installed three-owner binding separately. The ordinary Core workspace
route remains available under the same explicit selection.

Admission invokes the selected graph. It does not generate module objects or
link an ELF. A patch, another producer or a different import format cannot
replace the retained workspace binding.

Verification accepts `subject.kind=core`, a null base program and one
`core_admission` claim. Its evidence binds the current installation,
candidate and original graph receipt. It does not extend the bounded machine
refinement checker to arbitrary module programs.

Emission requires canonical lowering, executable output and the corresponding
verification receipt. The service rechecks the candidate binding; the builder
checks a fresh graph against that canonical Core before generating actual
module objects and the linked ELF. Original inputs, module sources, packets,
objects and graph/build receipts remain in the artifact lineage. Runtime
requires the selected Typed marker, target and format, the
`hia-native-typed-modules` backend and an unexecuted result.

The profile refuses evaluation, adoption, rollback, slot invocation and
machine-refinement claims. A compiled ELF is not execution permission.
Completed replay consumes the original result and artifact chain; it cannot
start another byte-production owner. Service receipt consumption may invoke
an additional graph before the builder's graph, so a build-local graph count
is not the complete MCP request count.

## Original two-format qualification

`tests/hia_native_helper_mcp_integration.py` accepts the same seven explicit
Typed fields in addition to its existing exact-source, binary, cold report
and authorized environment arguments. The default Typed qualification keeps
two separate scenes:

| Scene | Imported input | Original result retained |
| --- | --- | --- |
| Typed workspace | `core-workspace-json.v1` | Original workspace, Core, objects and unexecuted ELF |
| Declared module workspace | `module-workspace-json.v1` | Original interfaces, graph projection, Core, objects and unexecuted ELF |

Each scene has a distinct request prefix and original durable owner. The
observer checks its terminal report, original request hash and installed
profile, then restarts transport and replays that exact request without
creating a new owner. Both scenes retain their original context deadline,
candidate limits, refusal checks and shared retained-byte ceiling.

## Optional package and lockfile scene

Add `--typed-module-package-roundtrip` to the same fully configured
qualification invocation to append a third scene. This flag requires all
seven Typed fields and preserves both original scenes.

The observer materializes the issued two-module example as an application
package and one exact-version local dependency. It invokes the admitted
Hepta `tools/hia_module_package.py` first with `lock`, then with `resolve`
using the first command's exact lock bytes. The project has six explicit
input files, no registry lookup or implicit network resolution.

Both original CLI invocations have their own 30-second preparation limit.
They complete before the third MCP context is frozen. Their stdout, stderr,
input bytes and exported records are retained. Missing files, a changed
source or lock, a failed or timed-out invocation, shared file links and
replacement of an export's original filename keep preparation at `HOLD`.
There is no retry with a new hidden invocation.

The exported workspace must preserve the issued modules, interfaces, entry
and target, with the dependency before its consumer. The observer checks
canonical records, every original input byte, the supplied lock and the
resolver's exact `RESOLVED_UNADMITTED` scope. Package resolution performs
zero native graph calls and grants neither Core admission nor execution.
The third scene then imports those workspace bytes through the ordinary
selected module MCP route and obtains its own Core admission and ELF result.

Package preparation and all three scenes share the original 64-MiB retained
byte ceiling. The existing 60-second context, 10-second native execution
limit, 256-MiB native memory budget and 16-candidate limit are unchanged.
The third scene has its own original owner, request prefix, disabled slot
name, transport restart and replay checks; it cannot borrow either earlier
scene's report or turn a preparation failure into a pass.

The test fixture `tests/fixtures/hia_module_package_eef_exports.json`
contains the original source-only CLI export bytes from Hepta
`eefde695d20e4364993928524f3b67dd3801ba25`. It supplies reproducible
parser and refusal controls. It is not a native image, an installed
composition or a substitute for a fresh actual three-scene MCP run.
