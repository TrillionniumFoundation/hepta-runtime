# Private HIA release pair

The existing private Runtime release now retains the actual binaries needed for
installation. A separate downstream job consumes those exact bytes and creates a
Linux x86_64 Runtime/Hepta candidate package. All outputs are private Actions
artifacts. No GitHub Release, registry publication, service restart, credential
change or production deployment occurs.

## Automatic entry and unchanged gates

`.github/workflows/release.yml` keeps manual dispatch and also runs on pull
requests that change its release workflow, either packager, the packaging tests,
this document, or `.agents/release.md`. It checks out the exact PR head, uses only
`contents: read`, and disables persisted checkout credentials.

The original `verify-release` job retains its 90-minute limit, Rust 1.95.0,
cargo-nextest 0.9.137, unfiltered locked all-target/all-feature nextest with one
test thread and zero retries, and the original file-capability tests. The release
build is still exactly `cargo +1.95.0 build --locked --release`, with the original
default features. The wrapper records the complete materialized source tree,
actual command/output, tool versions, both binary hashes/lengths/modes, and the
unchanged source after the build. It does not turn a failed or interrupted build
into a release receipt.

The downstream `qualify-private-pair` job has the existing common integration's
45-minute limit. It downloads the artifact from the **same workflow run**,
checks every archive member before materializing it, rejects links, duplicate or
unlisted paths and any changed binary, and verifies the original complete source
and build receipt. It uses the downloaded release binary for the original full
ordinary MCP lifecycle. It never rebuilds a replacement binary after that gate.

Hepta is fixed to `aeab93f55ee1273d977902dd2aaadb095b7bfb2c`, tree
`4ef1975d72602eb7fe8fd9df3c7c3efd1d7fc904`. The pair requires the exact current
catalog bytes, SHA-256
`28673df88e8a1af7403b68c200f6c39df3f63bc9b3b491e349db07326395be2f`,
and the existing twelve-tool `hia_mcp_catalog.verify_native` contract. The current
catalog remains separate from the retained eleven-tool Mac activation protocol.

The original common source controls, source-only cold replay (180 seconds plus
3 seconds cleanup), language coverage, and real ordinary MCP/SSH/consumer gate
run on this source and binary pair. The MCP invocation explicitly selects both
native assembly parsing/position records and native assembly rendering, retaining
its original replay, owner, malformed-image, wrong-pin and no-fallback controls.
This job does not select a Typed, complete-pipeline, ARM owner, pending-view or
production activation profile on their behalf.

## Artifacts and compatibility

The original artifact name `hepta-runtime-linux-<exact Runtime source SHA>`,
`hepta-runtime-release.tar.gz`, `hepta-runtime/` archive root and
`hepta-runtime-release-manifest-v1` remain. Both original binaries and every
tracked `deploy/` file are present. Additional provenance files retain the actual
build receipt, stdout/stderr and source inventories. Existing manifest fields
keep their meanings. New fields describe build/source custody only.

The downstream artifact is named
`hepta-hia-private-linux-pair-<exact Runtime source SHA>-<run attempt>`. Its tarball
contains:

- Both original Runtime release binaries and tracked deployment scripts.
- Complete Runtime and Hepta Git source archives and actual source inventories.
- The Hepta sdist and wheel, built from the original sdist, with every Python
  module and every explicit package-owned resource checked against source bytes.
- The exact `z3-solver==4.15.4.0` platform wheel, with its downloaded bytes and
  metadata retained, allowing the original optional verifier dependency to be
  installed without a later network resolution.
- Identity, assembly/Core parser and assembly renderer images, original component
  manifests/build receipts, matching cold B3, and a separately hashed relative
  helper bundle. Component source/image/manifest bytes are unchanged. The bundle
  path transformation is recorded; its SHA is not relabelled as the original
  absolute bundle's SHA.
- The twelve-tool catalog and frozen family contract, original common MCP records,
  original cold/nested reports, build/download receipts, and installed discovery
  observations.
- `INSTALL.md` with the exact discovery identities and an explicit operator
  configuration procedure. It contains no operator credentials or host policy.

The pair manifest is `hepta.runtime.private-hia-release-pair.v1`. It is a new
private packaging record; it is **not** a new version of the historical
`hepta.hia.release-lock.v1` Mac activation authority. The legacy Mac consumer and
its old source/tool-count admission are unchanged.

## What the package actually qualifies

| Observation | Required before a successful pair artifact |
| --- | --- |
| Actual retained Runtime binary matches its original normal Cargo build | Yes, both binaries, full source before/after and archive bytes |
| Current source-only HIA cold rebuild | Yes, original 180 + 3 second owner and full original checks |
| Ordinary MCP using that exact Runtime binary and current Hepta source | Yes, original lifecycle and all original refusals |
| Native component byte relocation | Yes, identical component manifests/images and separately bound relative bundle |
| sdist → wheel → install | Yes, original process owner with a single 60 + 3 second limit |
| Fresh isolated Worker discovery from the installed wheel | Yes, package-only loaded module origins and exact worker/backend/catalog/relocated-helper identities |
| Compiler cold rebuild from the installed package | No |
| Ordinary Rust MCP against the installed Python environment | No |
| Same Worker simultaneously using helper, complete-pipeline or Typed selectors | No; original exclusivity guards remain |
| Whole Worker rewritten in HIA, universal program proof or production service activation | No |
| Mac, ARM, phone, or all-LAN-device installation | No |

The separate source and installed scope fields are deliberate. Source-based MCP
success does not become installed MCP success by copying an image or generating
a manifest. A later installed-service gate must execute that service and retain
its own complete binary/source/configuration/owner evidence before changing those
fields.

## Evidence and failures

The workflow preserves raw cold, language, source-control, MCP and packaging
evidence even when a stage fails. A package is published as a successful private
pair artifact only after all predecessor stages and packaging checks succeed.
Original reports keep their original runner paths. Those paths document the
original execution; they are not instructions to recreate an old runner or infer
that a relocated report is a new qualification.

The archive manifest records each file's SHA-256, byte length and mode, and the
packager reads back the completed archive before returning success. These records
provide integrity and source correspondence inside the retained workflow. They
do not claim an external signature, a new trust root, or a proof that the compiler
and operating system cannot be faulty.

`tests/test_private_release_pair.py` exercises real temporary files and archives,
source drift hidden behind a clean Git status, binary and receipt mismatch,
boolean-as-integer reports, partial/foreign MCP reports, path/link/duplicate tar
refusals, exact native relocation, and missing/foreign wheel resources. The test
payloads are explicitly nonexecuted fixtures. Passing those controls alone is not
a Rust build, cold replay, real MCP, wheel-installation or release qualification.
