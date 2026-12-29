# Independent execution of HIA source programs

The checks run twenty pinned HIA programs in a JavaScript reference evaluator.
It can start from text files in clean checkouts without a prebuilt HIA
compiler, a Worker, a Python wheel or an existing installation. Its output
includes SHA-256 identities for newly assembled Linux x86-64 machine code.

## Reproduce

Run from a hepta-runtime checkout containing these tests. Set CURRENT to a
clean Hepta checkout at `632c7a928a762b2de842fed56f4d658ad07ff675`.
Use Node.js 18 or newer. Allow several minutes per command. The
process prints progress on standard error and a JSON result on standard
output. The following calls create no project files.

```bash
node tests/check_hia_source_execution.mjs "$CURRENT" seed
node tests/check_hia_source_execution.mjs "$CURRENT" slot
node tests/check_hia_source_execution.mjs "$CURRENT" hosted
node tests/check_hia_source_execution.mjs "$CURRENT" mcp
node tests/check_hia_source_execution.mjs "$CURRENT" mcp-package
```

On a POSIX development system, the `seed` and `mcp-package` commands
also accept a new export directory as the last argument. Supply two
unused paths under a private parent. These forms write read-only files without
execute permission and verify all bytes after writing. Other modes have
no export option.

```bash
node tests/check_hia_source_execution.mjs "$CURRENT" seed "$SEED_DIR"
node tests/check_hia_source_execution.mjs "$CURRENT" mcp-package "$SERVICE_DIR"
```

The seed file is named `compiler`. The service directory contains
`hia-mcp-job-bridge`, `hia-mcp-request-audit` and `hia-mcp-service`.
An export is a build product only. Independently verify all input and
output pins before using any exported code.

For the two additional comparisons, set ARCHIVE to a separate checkout of
Hepta at `33c3a026adbe7e2c163dce1897e73e898da5aade`.

```bash
node tests/check_hia_hosted_manifest_sources.mjs "$ARCHIVE" "$CURRENT"
node tests/check_hia_worker_catalog_migration.mjs "$ARCHIVE" "$CURRENT"
```

The first comparison reconstructs the HIA source and table using the
archived authoring template. The second compares the Hepta catalogs to
the embedded Runtime catalogs and rejects the two crossed pairs.

## What executes

The evaluator checks fixed source digests before translating approved
programs into JavaScript functions. It implements their unsigned integer
operations, block arguments, checked shifts, calls and bounded buffer
access. The approved source files, JavaScript engine, evaluator, input
reader and digest implementation are trusted for this test. The evaluator
only covers the operations used by these programs.

### Standalone compiler

The `seed` mode executes `agent_rebuild.hepta` on the original
`selfhost.hepta` with the S request. The HIA assembler builds both
the framing program and the executable compiler. Both SHA-256 values
must match the original standalone build. The compiler has 628,650 bytes
and SHA-256 `763df38d867534620301c4581108d5c4cda7cda15d07e4475f306c50c6ea8d60`.

### Hosted helpers

1. The HIA source-build policy accepts the three source rows in each
   HIAREL01 input. The second input supplies the hosted manifest program
   under the source builder's required first role name.
2. The HIA assembler builds the six interleaved source and binary rows for
   each kit. The pack operation assembles the three sources again and
   compares each image. HIA packs the resulting HIASBL01 frame into an
   ELF. Each kit also exercises rejection of a truncated source envelope
   and rejection of a changed first image.
3. The same assembler reads twelve helper sources from CURRENT. The
   verifier compares their images with the independent Runtime inventory.
4. The hosted HIA manifest policy consumes those images, their source
   bytes, the new compiler image and the HIAHMT02 recipe table. It produces
   twelve helper manifests and three bundles. Fifteen changed tables,
   fifteen old protocol tags and fifty changed source, image, compiler
   or child inputs must each return policy code 16 with zero result length.

### MCP sources

The separate `mcp` run reads the pinned `native.list` from
`experiments/hia_wide_direct`. It runs the source selector and the bounded
assembler in JavaScript for all 62 source files under
`examples/hia_bootstrap`. These are separate from the twelve hosted helper
sources. The assembly inputs for the three recursive programs need the
explicit HBR1 tag. The untagged inputs must fail.

The run checks the pinned digest of every source, every flat image and
every relocatable ELF object. It parses the ELF section headers and
compares the only executable section to the complete flat bytes. The
expected totals are 9,339,872 flat bytes and 9,375,768 object bytes.
Use `experiments/hia_wide_direct/native.sh` in a trusted Linux development
environment for the native command generations and selector comparison.

### MCP packaging

The `mcp-package` mode rebuilds all 62 flat images from CURRENT. It
checks the 64 role assignments in the pinned lineage. The bridge and
service share the canonicalization and SHA-256 bodies. The HIA packers
consume the assembled images in role order and produce the job bridge,
request audit and service. The service contains both upstream products.
The test checks each full input packet and output ELF against the fixed
package inventory and covers 35 packer calls including 32 refusals.
These are program return codes in the reference evaluator. The test
does not issue native process receipts.

### One slot-status request

The `slot` mode projects the 12 public HIA tools without rounding the
catalog's unsigned 64-bit bounds. It drives the HIA SDK and session
programs through initialization, a list request, all 15 dispatch routes
and an unknown tool. The public slot tool has schema index 12 and private
route 16. The private resource-read route is 12. History, archive and usage
queries use 13 through 15. Only slot status proceeds beyond tool routing.

For slot status the test supplies an isolated reference context and an
empty slot fixture. It checks the argument span, input diagnostic, context
admission, canonical Worker request and digest. The HIA ledger receives
a real empty-snapshot packet. The status producer consumes the resulting
64-byte observation and the checked ledger identity. The response schema
and JSON-RPC renderer verify the structured and text replies. The script
reports digests and refusal labels without persisting any request or state.
The JavaScript harness supplies fixture inputs and moves the buffers
between HIA programs. It never reads an installed ledger or connects to
a controller. It tests neither SQL transactions nor concurrent mutation.

### Compare on native Linux x86-64

The separate Python component test uses three freshly assembled, pinned
helper images and seven original MCP images. ROOT is the clean CURRENT
checkout. DIRECT is the private output of the original
`experiments/hia_wide_direct/native.sh` and SEED is the checked compiler.
Set TMPDIR to a new private directory on a filesystem that permits
execution. Each supplied program must come from a trusted build.

```bash
python3 -IB tests/check_hia_native_slot.py "$ROOT" "$DIRECT" "$SEED"
```

The test uses the project's Linux native image loader. It runs the
compiler and the ten flat images. It checks the final 2,071-byte response
against the JavaScript reference SHA-256
`f46d5c0f71214f26bb1b2bd52db0aabee81b62092b750e50db821bdfe7c5fbc5`.
The test uses the same empty slot fixture. It does not start a Worker or
the service, invoke SSH or inspect production state. The JavaScript run
also checks a separate archived catalog supplied by hepta-runtime.

## Scope

The JavaScript exercise compares machine code and metadata. It does not
execute the emitted ELF files, test operating system process exits, run
the MCP service, select an installation or attest a deployment. For a
Linux execution check, see [the native component tests](HIA_HOSTED_MANIFEST_V2.md).

The older native-v1 catalog admits eleven tools. The default catalog admits
twelve, including `hia_slot_status`. Five tool records remain identical
and six have schema changes. The default import choices include
`hia-asm.v2` and the new workspace formats. The emit choices include
`executable` and `explicit_scalar_leaf`. Contract comparison alone
does not establish that an older Worker implements any of these choices.


## Second host

Node v22.23.3 on Linux x86-64 reproduced all three command-line checks
using the pinned Hepta source inputs in 7d96c9e and the archived catalog
file at 33c3a02. The source identities are checked by the scripts. The
reference revision in the reports is the catalog and source baseline.
The actual input snapshot contains additional experiments. Only the
required Runtime files were staged in a private working directory.

- [Hosted component results](hia_source_hosted.json) cover 12 helper
  images, 15 manifests, 80 manifest refusals and 4 source-kit refusals.
- [MCP source results](hia_source_mcp.json) cover 62 HIA source files
  and 124 machine artifacts.
- [Catalog comparison](hia_source_catalog.json) includes both negative
  cross-pair checks.

These command-line results are separate from native program execution
and from deployment or production readiness.

The same Linux development host also reproduced the [seed](hia_source_seed.json),
[three packaged programs](hia_source_mcp-package.json) and [slot reference](hia_source_slot.json).
Run the seed and mcp-package modes with a new export directory to include the
export list in the receipts. The service bytes from the JavaScript evaluator
match the service built from the native compiler in a new private directory.

[The native component test](hia_native_slot.json) used the freshly built
direct images and the standalone compiler. It returned the same 2,071 bytes
as the JavaScript interpreter for the isolated empty-slot fixture. Ten
negative controls were checked natively. The interpreter additionally
rejects the old tool catalog. The private v26 controller and service
also reproduced the seven published observation cases in
[Hepta](https://github.com/TrillionniumFoundation/Hepta/blob/7d96c9e54585fd892b5c29338acd584831f9af23/experiments/hia_direct_controller/service.json)
with no network connects. None of these trials opened a production store.
