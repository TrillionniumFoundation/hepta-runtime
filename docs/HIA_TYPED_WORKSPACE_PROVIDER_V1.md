# Typed workspace compile-only delivery through Runtime

Status: authored candidate, disabled pending the combined Hepta source and its official generated catalog. This document does not identify a qualified installation. The producer commit, worker digest, backend digest and catalog digest for this composition are not yet bound to this Runtime candidate. A separately generated Hepta artifact does not qualify this integration.

## Exact Runtime basis

This review source is based on Runtime commit `388d6685cab454080ddbe18b1998600a28bb0060` and tree `ec4119c4fe1e2890d67b642d302bcba87c85f170`. It preserves that main snapshot's sixteen administrator fields, finite shared-scalar and native-leaf execution selections, and bounded harness lifecycle, then adds the seven Typed fields below. The older Typed authoring on `23aa91f83e29c2da9f7cf70516b797fdf91fac92` also inherited fifteen ARM fields from a divergent audit stack; those fields are not restored here. The profile keeps `deny_unknown_fields`, so an ARM field is rejected even when its supplied value is null.

The original `selfhost-scalar-shared-execution-v1` and `selfhost-scalar-leaf-execution-v1` selections, exact paired delivery/compiler requirements, original process identity, proof scope, artifact binding and version epoch checks remain. The native-leaf harness keeps its original context clock, business deadline, post-business observation and cleanup stages. That scalar capability does not authorize Typed ELF execution. The main catalog and workflow Hepta pins remain their original bytes in this source preview. The new Typed positive schema controls intentionally require a later official catalog and matching source/installation pair; they have not run.

## Administrator selection

The profile is `hepta.hia.agent.typed-scalar-workspace-elf.v1`. It names the fixed HIA graph, scalar-module object and ELF-linker composition. Runtime passes the following seven administrator fields to the existing one-request worker:

| Runtime configuration field | Fixed worker argument |
| --- | --- |
| `typed_scalar_workspace_profile` | `--typed-scalar-workspace-profile` |
| `typed_scalar_workspace_graph_manifest` | `--typed-scalar-workspace-graph-manifest` |
| `typed_scalar_workspace_graph_manifest_sha256` | `--typed-scalar-workspace-graph-manifest-sha256` |
| `typed_scalar_workspace_object_manifest` | `--typed-scalar-workspace-object-manifest` |
| `typed_scalar_workspace_object_manifest_sha256` | `--typed-scalar-workspace-object-manifest-sha256` |
| `typed_scalar_workspace_linker_manifest` | `--typed-scalar-workspace-linker-manifest` |
| `typed_scalar_workspace_linker_manifest_sha256` | `--typed-scalar-workspace-linker-manifest-sha256` |

All seven fields must be present together or omitted together. The three manifest paths must be distinct, absolute, normal paths permitted by the existing host read policy, outside protected roots and the mutable HIA state directory. Each digest must be a lowercase SHA-256 value. The installed worker also validates the actual fixed owner selection and common compiler identity; a syntactically valid path or digest does not establish that identity.

This selection excludes the existing native-helper bundle and selfhost compiler/delivery/execution profiles. ARM selection fields are unavailable in this main-based configuration. A future broader catalog cannot introduce an unselected ARM result or grant a target selection by itself. It does not change host execution or write permission, permitted roots, the worker executable, resource limits or process ownership. No caller can supply these seven fields through a tool request. Omitted or explicitly null fields serialize away, preserving the previous request shape for an otherwise unchanged configuration. A new source or catalog version must still use its actual newly generated installation identity.

## Caller route and result binding

The eleven tool names and their annotations remain unchanged. There are two explicit input-schema additions: `hia_candidate` accepts the data format `core-workspace-json.v1`, and `hia_emit` accepts the output kind `executable`. Their availability in a schema does not activate this producer.

With the profile selected, a caller retains the original workspace as an artifact, creates the discovered compile-only context with its declared entry, and imports that workspace. Hepta retains the canonical Core candidate separately from the original workspace and its current installed three-owner binding. Admission invokes the graph path; it does not produce module objects or link an ELF. A patch or another import format cannot replace this binding. Other producers must reject the workspace import format.

The selected verification route accepts only `subject.kind=core`, a null base program and one `core_admission` claim. The result carries the exact configured Typed profile, `x86_64-unknown-linux-gnu` target and `elf` format. Its scoped checker retains the installation identity and evidence. This does not extend the existing v1-v7 translation proof profile to v8, prove cross-module machine behavior or authorize execution.

Emission requires canonical lowering, executable output and a retained verification receipt. The service validates the receipt against the same candidate and current binding. The builder rechecks a fresh graph against the retained canonical Core before producing the actual module objects and unexecuted linked ELF. Raw workspace/Core, module sources, packets, objects, graph/build receipts and linked bytes remain part of the Hepta artifact lineage. Runtime binds a successful result to `hia-native-typed-modules`, the exact Typed marker/target/format, `linker_used=true` and false execution, adoption, LLVM-codegen and external-assembler claims.

A successful response cannot switch a configured producer, introduce Typed metadata when unselected, or grant executable delivery to another producer. Typed execution, evaluation, adoption, rollback and machine-refinement claims are refused. Completed replay validates the original retained artifact chain; it does not repeat byte production. Service receipt consumption can invoke a fresh graph before the builder's own fresh graph, so a build-internal graph count is not the entire MCP request count.

## Pending implementation gates

The source draft adds configuration, fixed argv mapping and response binding, together with pure transport/schema controls and an actual Router metadata control. Those controls do not run HIA images or generated ELF. Their positive Typed fixtures require the official combined Hepta catalog accepted for this Runtime pair. No such catalog is bound in this source preview.

Before enabling a product pairing or claiming qualification, the combined Hepta source must preserve the independent helper/frontend and pure-state changes, run its official generator and installation checks, and supply actual source/worker/backend/catalog identities. The three route descriptions in this draft preserve the full current-main wording, including native-leaf delivery, and append only the Typed clauses. Their literal equality with a future official catalog is a separate unresolved gate. The frozen Hepta 33bc/4ff0 composition lacks the newer Hepta main leaf implementation, so its catalog cannot replace this Runtime main catalog as a complete paired product. The combined Hepta source must first retain both implementations and generate their real joint contract. Earlier ARM capabilities also remain unavailable to this Runtime configuration. Runtime must copy the exact generated catalog bytes, resolve that description pairing without hand-editing the catalog or dropping positive controls, run its official family/REA generators, scan every tracked configuration literal and call site, and pass formatting and the relevant source and Rust controls. The existing REA ledger's 229 OPEN / 0 qualified boundary remains unchanged.

Actual source-tree, installed-package, one-request worker and ordinary MCP controls must independently exercise candidate admission, Core verification, executable emission, original artifact readback, replay and refusal paths. They must measure every actual graph call, distinguish graph admission from object/linker production, and retain failure and partial-publication evidence. Current authoring and static review do not satisfy those gates. The original Runtime and Hepta qualification histories remain attached to their original source pairs.
