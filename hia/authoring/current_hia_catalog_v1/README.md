# Current HIA Worker catalog configuration v1

The original native public application rejected an otherwise valid HIA Worker
profile carrying the current `src/mcp/hia_tool_catalog.json` digest. The original
validator admitted only catalog `6ec74ddd…`; the actual current catalog is the
complete 233,965-byte document with SHA-256
`bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26`.

This is a new source profile, `hepta.runtime.current-hia-catalog-config.v1`.
The generator changes exactly nine `u64` constants in `f57/b0`, the literal
installation table. They cover the 64 digest bytes at workspace offsets
`[24865,24929)` and preserve both neighboring literal fragments. All other
instructions, functions, error text, validation ordering, resource limits and
path policy remain exact. The author parses both complete HIA programs and
reverses the nine instructions to reconstruct every original source byte.

The original `native/config_validation_span_rea.hepta`, original corpus, original
native validators and all historical reader pins remain unchanged. The default
public builder selects the new validator explicitly. Its source change has a
complete inverse to the retained original builder. Before its usual historical
readers execute, the current profile admits all 1,539 source files in the retained
public binding and constructs their complete private physical snapshot. The
unchanged original readers execute on that snapshot; the actual current sources
are checked again afterward.

The unchanged packed I/O dependency authors also execute against this complete
original source view, because they reproduce and compare the old full builder
text. Their snapshot is retained with the build evidence. The 144 direct images,
including the new validator, compile freshly from the actual current checkout.
No historical author assertion or expected byte identity is relaxed.

Generate with `author.py --runtime CHECKOUT --hepta HEPTA --output FRESH_DIR`.
The public source closure binds the complete current catalog file, the author,
the generated HIA source, its derivation metadata, the reader, and its tests.
Regeneration is required for another catalog. Arbitrary, old, truncated or
case-changed catalog digests remain invalid in the new profile.

Configuration admission does not itself establish native Worker dispatch. The
public startup, `tools/list`, and `hia_describe` observations retain full raw input,
output and process execution traces, and report that boundary separately.
The native runner requires all 124 tools in this configured profile and the exact
eleven HIA names. The observed `hia_describe` result is the explicit
`BLOCKED_UNKNOWN_TOOL` state; its catalog admission result cannot qualify Worker
dispatch. The runner admits complete source buffers before loading its runtime
control modules and executes the unchanged original corpus in a fresh complete
source snapshot without cached bytecode. The source tests include a real
timestamp-valid stale bytecode cache with identical source size and mtime.
