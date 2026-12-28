# Explicit native collection Worker contract

`native-collection-v1` is a separate compile-time HIA contract for the native
collection Worker's eleven-tool interface. The binary embeds the complete
reviewed `src/mcp/hia_tool_catalog_native_collection_v1.json`. Requests and
reports must match that exact catalog digest and its complete schemas.

The reviewed source is Hepta `e3fb542258e80f63deec9898279ccfec5bd2e16e`, tree
`79a5330bc0344814898e16ca1161d3f93d635feb`. Its catalog is 346,959 bytes, SHA-256
`2a4a57178273c289c3b19435d29f9dbda5bc2b18ec967565a3b8daf4f277781e`.
[The source record](qualification/hia-native-collection-catalog-source.json)
keeps the separate raw and normalized identities and limits this record to
catalog provenance. Worker construction and binary qualification are separate.

## Build identity and registration

```sh
HEPTA_HIA_BUILD_CONTRACT_PROFILE=native-collection-v1 \
  cargo +1.95.0 build --locked --release --bin hepta-runtime
```

The build script accepts an absent selector, `default`, `c703-native-v1`, or
`native-collection-v1`. Unknown, empty and malformed values fail the build.
Cargo tracks the selector and all three frozen catalog files. Runtime
configuration, tool arguments and Worker reports cannot replace the compiled
catalog or change the build profile.

The raw Worker catalog digest identifies every byte of the Hepta source catalog.
The deployment checker uses the existing `freeze_catalog` and `ToolContract`
normalization to derive its separate family-contract identity. These two
identities have different inputs. A deployment-contract digest cannot be used
as a Worker's raw catalog pin.

```sh
python3 -B deploy/hia_mcp_catalog.py \
  --build-contract-profile native-collection-v1 \
  --native-tools /retained/actual-tools-list.json \
  --output /new/private/native-collection-family-contract.json
```

The checker requires a complete actual `tools/list`, with the exact eleven
names, descriptions, input and output schemas, and operation annotations.
Matching the tool count is insufficient. A C703 definition substituted into the
collection catalog fails the comparison, even though both expose eleven names.
The fixed private-release payload contains the third raw catalog and its
normalized deployment contract alongside the existing profiles.

## Interface boundaries

| Capability | Default | C703 native | Native collection |
| --- | --- | --- | --- |
| Tools | 12 | 11 | 11 |
| `hia_slot_status` and describe `observation_key` | Admitted | Refused | Refused |
| `hia-asm.v1` and `core-json` imports | Admitted | Admitted | Admitted |
| `hia-asm.v2` and module workspace imports | Admitted | Refused | Refused |
| Typed workspace v3/v6 imports | Refused | Admitted | Admitted |
| Core workspace import and executable emission | Admitted | Refused | Admitted |
| Explicit scalar leaf and ARM object owner profiles | Admitted | Refused | Admitted |
| Distinct native checker response form | Refused | Admitted | Admitted |
| Later complete-source, scalar-call and v9 module selections | Admitted when explicitly configured | Refused | Refused |

Native and Python checker forms remain separate closed schema alternatives.
Neither form permits global safety, execution-authority or unscoped claims.
The existing operator profile validation, resource limits, fixed argument
construction and full original request/report bindings remain in force.

Each eleven-tool build observes only owners of its own compiled catalog. The
default build retains its existing explicitly reviewed historical catalog list.
The new profile does not add a historical catalog to that list and does not
admit a new request under any other profile's digest.

## Qualification

The HIA helper workflow runs the three build profiles in both Cargo feature
modes. Each mode keeps the pinned Rust and nextest versions, one test thread,
zero retries, the existing filters and the original outer deadline. The new
profile's controls exercise its exact registration, cross-profile refusals,
workspace formats, native checker alternatives and unavailable later routes.
The original default and C703 controls remain in the matrix.

A local build or passing protocol control establishes only its stated scope.
Actual qualification retains the exact source commit and tree, source catalog
bytes, build command and profile, compiler/test-runner versions, binary digest,
actual registration, complete original logs and final process observations.
A new native collection installation additionally requires its own admitted
seeds, cold/source construction, WorkerInstall receipt, complete inventory and
canonical release subject. Existing source-worker lifecycle reports do not
supply those construction receipts.

[The installed-release cross-host gate](HIA_CROSS_HOST_LIFECYCLE.md) consumes
already-built real installations. It keeps one operator authority and tests
selection, controller restart, old frozen mutation recovery after selecting a
second installation, and actual terminal lease consumption. It records whether
the two subjects differ in collection, Worker identity or installation root.
A changed installation path alone is not a claim that Worker source changed.

The selected client's discovery request is `{"section":"manifest"}`. It
uses the explicitly supplied eleven-tool catalog, reads the actual manifest,
and uploads an artifact with an explicit request key. It does not require the
default-only describe observation key or slot-status route. Readonly discovery
continues to bind the full selected profile; explicit mutations retain their
original tool/key owner across the selection change.
