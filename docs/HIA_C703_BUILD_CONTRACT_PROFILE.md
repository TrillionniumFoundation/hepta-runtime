# Explicit c703 native-worker contract build

The default build embeds the current leaf, ARM object and Typed workspace catalog:
`ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29`.
The earlier `ef8811bbcdc763c7cd8729a4429c624db92b1c04c045281fbd7955e35f76c55c`
catalog is retained for observing an original operation's owner. It is not the
default build catalog and cannot select a new request's contract.
The separate `c703-native-v1` build embeds the complete catalog from Hepta
`c70309069c56a222cd08d1cea93c6a50d159deb7`:
`5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68`.

These contracts have different supported interfaces. The c703 branch has
typed-workspace-json.v3/v6 import and a distinct native-checker receipt form.
It does not contain the default build's explicit scalar-leaf or ARM object
owner/proof profiles. This change does not combine the two language backends.

## Build and observe one fixed profile

```sh
HEPTA_HIA_BUILD_CONTRACT_PROFILE=c703-native-v1 \
  cargo +1.95.0 build --locked --release --bin hepta-runtime
```

The build script accepts an absent value, `default`, `c703-native-v1`, or
[the separate `native-collection-v1` profile](HIA_NATIVE_COLLECTION_BUILD_CONTRACT.md). Empty, malformed and unknown values fail before compiling
the application. Cargo tracks the selector and all three catalog files as build
inputs. The compiled profile cannot be changed by a tool argument, runtime
environment variable, worker report, or runtime-config path.

All eleven real Rust routes obtain their descriptions and input/output schemas
from the same compiled catalog. The existing generated-router comparison is
retained. The provider still requires exact catalog equality before preparing a
job, passes that exact digest in its fixed worker argv, and validates the
original request/profile/worker/backend/catalog identities on terminal reports.
The original mutation owner remains tool plus request key.

The c703 build additionally refuses operator selection of the other catalog's
leaf and ARM owners. It does not discard unsupported result fields, weaken
schema checks, infer a schema from a response, or retry another contract.

The deployment-family checker has the corresponding explicit offline option:

```sh
python -B deploy/hia_mcp_catalog.py \
  --build-contract-profile c703-native-v1 \
  --native-tools /retained/actual-tools-list.json \
  --output /new/private/c703-family-contract.json
```

Its default output remains unchanged. The selected checker compares the
complete actual eleven-tool registration, including typed schemas,
descriptions and operation annotations. An observation from the other build
does not pass. This offline option does not select or reconfigure a server.

## Qualification and reference scope

Each profile needs its own exact source, build command, binary digest and
registration evidence. Default-profile CI results do not qualify a c703 build.
The original default tests remain in place. Additional controls cover the
closed selector, both exact catalog bytes, c703 workspace formats/native
checker representation, rejected caller selection, rejected cross-catalog
configuration and unchanged worker report binding.

A source-qualified protocol comparison may use this separately identified
binary as a new reference. It must retain the original frozen corpus and its
limits, all earlier failures, and the original reference's identity. This
build is not the historical beb253af reference and cannot change that gate's
old result. Catalog compatibility is not whole-Worker qualification, native
HIA compiler refinement, a production deployment, or authority to execute
unverified code.
