# Independent execution of HIA source programs

The checks run six pinned HIA programs in a JavaScript reference evaluator.
It can start from text files in clean checkouts without a prebuilt HIA
compiler, a Worker, a Python wheel or an existing installation. Its output
includes SHA-256 identities for newly assembled Linux x86-64 machine code.

## Reproduce

Run from a hepta-runtime checkout containing these tests. Set CURRENT to a
clean Hepta checkout at `632c7a928a762b2de842fed56f4d658ad07ff675`.
Use Node.js 18 or newer. Allow several minutes per command. The
process prints progress on standard error and a JSON result on standard
output. It creates no project files.

```bash
node tests/check_hia_source_execution.mjs "$CURRENT" hosted
node tests/check_hia_source_execution.mjs "$CURRENT" mcp
```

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

## Scope

This exercise compares the machine-code and metadata bytes. It does not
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
