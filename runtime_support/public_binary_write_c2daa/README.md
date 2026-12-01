# Retained c2daa native binary writer

This directory keeps the independently qualified HIA writer from commit
c2daa6c57dcc3aef99ea478efcef82db3bdde3d5 reproducible beside the current public
writer. The current scripts/hia_native_public_binary_write.py, current stdio
assembly and current strict-base64 author remain unchanged.

The retained source implements its own native path owner and four actual
executable variants: production, observed, descriptor-zero and close-error.
Its original nine-method qualification includes full filesystem results,
partial writes, descriptor-zero ownership, close EIO and repeated-close
cleanup, malformed/private-capacity refusals, 20,565 strict decoder pairs,
21 decoder capacity controls, a real blocking lock, and parent-death reaping.
The original report is historical evidence for its exact source and CPython
3.14.4 reference; it does not qualify a new current executable.

The current public writer has separate current-owner, public MCP, actual SSH,
audit and asynchronous lifecycle evidence. Its retained helper report explicitly
says ptrace_fault_campaign_rerun=false. Those domains do not establish all of the
old writer's fault controls. This profile preserves the old source and original
controls without replacing the new public route or transferring qualification.

## Exact source projection

PROFILE.json binds all 99 files needed by the old builder and original tests.
Fifteen component files are retained byte-for-byte under source/. The other
84 files are existing, byte-identical dependencies in the current repository:
the complete original 74-member binary_write_body closure and its manifest,
two native build/loader drivers, three original Python reference files and four
authoring inputs. The original closure's own verifier remains unchanged.

The materializer only reads those declared files and writes a fresh, disjoint
directory. It checks fixed manifest bytes, exact retained membership, every
source byte and mode, physical input identity before and after copying, and the
complete resulting file set. It does not import a compiler, execute native code,
install a handler or modify the source repository.

Source-only commands, with RUNTIME_ROOT and a fresh SOURCE_PROJECTION selected
by the caller:

    python3 -I -B runtime_support/public_binary_write_c2daa/materialize.py \
      --source "$RUNTIME_ROOT" --check

    python3 -I -B runtime_support/public_binary_write_c2daa/materialize.py \
      --source "$RUNTIME_ROOT" --output "$SOURCE_PROJECTION"

    python3 -I -B tests/hia_native/test_public_binary_write_c2daa_source.py

## Original component execution

The following are the unchanged original entry points. They require a physical
Linux x86-64 host, the exact compiler commit
d3e2c90173cf733e42b299d0c4274df4b593a12f / tree
8d8b0fb8d015fb7edab302498bb9ed4c74ab6f49, its admitted bootstrap with B3 SHA256
bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0,
and the historical CPython 3.14.4 reference for that exact report. BUILD_OUTPUT
and CONTROLS_OUTPUT must each be new directories.

    "$REFERENCE_PYTHON" -I -B "$SOURCE_PROJECTION/scripts/hia_native_public_binary_write.py" \
      --source "$SOURCE_PROJECTION" --hepta "$PINNED_HEPTA" \
      --bootstrap "$ADMITTED_BOOTSTRAP" --output "$BUILD_OUTPUT"

    "$REFERENCE_PYTHON" -I -B "$SOURCE_PROJECTION/tests/hia_native/test_public_binary_write.py" \
      --source "$SOURCE_PROJECTION" --build "$BUILD_OUTPUT" --output "$CONTROLS_OUTPUT"

No variant selector is added: the original builder defaults to all four
variants. Its original author subprocess deadlines are 60 seconds, its
mechanical subprocess deadlines are 30 seconds, and each original application
process retains its 30-second deadline. This profile introduces no aggregate
native qualification timeout or replacement case count.

The source-only check and successful projection establish source custody only.
Actual build/qualification receipts must be obtained separately and bound to
their real source, compiler, reference interpreter and executable identities.
The historical report is never rewritten as a new success.
