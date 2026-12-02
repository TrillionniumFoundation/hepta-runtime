# Public REA evidence verification

This source generation adds `rea_verify_evidence` to the native public MCP
entrypoint. It has 23 registered routes out of the existing 136 declarations;
the other 113 routes are not qualified by this change. The executable contains
157 direct HIA members, 172 physical images, 271 HIA images including composed
dependencies, and 109 mutable descriptor slots. Registration alone is not a
business or lifecycle qualification.

## Public call and data ownership

The frontend selects kind 23 and local child 24. The existing file gateway
retains local child 23. Global gateway 106 invokes typed parameters 105,
configuration query 11, workspace-root projection 107, and the read-only body
108. Parameters preserve the original typed binder's handling of unknown
fields and errors. Root projection retains the complete original configuration
arena validator through a reversible bounded-input view.

The body creates an actual owner emitted by a HIA image. Its fixed thirteen
role table contains the owner, descriptor, read flow, verifier, canonicalizer,
SHA implementation, JavaScript number renderer, numeric parser, arena finish,
UniqueJson parser, span parser, error renderer, and file actor. The two numeric
images physically share the existing direct numeric members. No write lease,
edit actor, fabricated arena, or alternate JSON parser implements this route.

The file actor preserves the original path and root policy, opens the actual
read-only descriptor, reads at most the original 8 MiB boundary plus the byte
needed to detect overflow, and checks the same descriptor's metadata after
reading. The UniqueJson parser sees the original bytes, including duplicate
keys, parser depth limits, invalid Unicode, and numeric spelling. Verification
and response serialization retain the original business result and error text.

## Blocking I/O and request lifetime

The public bridge yields only while an actual descriptor operation is pending.
The mechanical worker calls the fixed HIA-emitted descriptor entrypoint in a
separately owned child sharing the original memory and descriptors. It does not
choose file policy or synthesize completion records. The parent reaps the exact
child with `wait4` before consuming its result or reusing its stack. All CPU
parsing, verification, hashing, and serialization run continuously after I/O;
they do not add cancellation insertion points to the original handler poll.

Each suspended request retains its own gateway/body descriptors and
continuations in a separate owned side allocation. The pending node remains
4096 bytes. The extra engine remains 16384 bytes, with descriptors at 8192 and
the enlarged high ownership bitmaps at 16128 and 16136. The cooperative marker
at 15168 precedes the eventfd, worker list, and worker count at 15176, 15184, and
15192. The sixth poll record ends at 816, before the original pending count.

Cancellation notification preserves the original future and suppresses its
response. Actual transport close follows the original five-second drain, then
drops the handler. If an I/O child still borrows the descriptor, Drop transfers
the real owner to the runtime's orphan list. The runtime joins that actual I/O
before destroying the descriptor, owner, stack, and wake descriptor. It neither
replays the operation nor kills the worker to imitate successful cleanup.

## Reproduction and qualification

`integration.json` records every change to the complete 1742-file predecessor
author source domain at `c72f73873fcd82c44f9240b3dae2edc6fe4cbcae`.
`scripts/public_rea_verify_build.py` reconstructs that domain byte for byte,
executes its unchanged 27-product source author, regenerates all seven new HIA
products, and checks the full inverse and forward transformation. The ordinary
runtime builder compiles the current products with the fixed HIA compiler;
Python and assembly authoring/reference steps do not replace native execution.

The reproducible Rust oracle uses the four unchanged original REA source files,
Rust 1.95.0, and the 39 exact dependency versions and checksums from the original
lockfile. Its runtime configuration is an explicit roots fixture. It executes
the original file and verification functions and typed binder, and does not
claim to execute the complete original Rust MCP service.

The checked-in qualification captures separate, version-bound results:

- `qualification/rea_public_verify_original_v1`: actual native core and typed
  parameters against 1583 original records, 41 raw JSON/parser/8 MiB controls,
  and 49 typed parameter cases, with complete captured frames and results.
- `qualification/rea_public_verify_native_v1`: 1673 actual public calls and six
  actual lifecycle controls, including held read workers, cancellation,
  transport close with outstanding I/O, same-descriptor mutation, and continuous
  CPU-stage response ordering. The observer reads process state and uses an
  external stop fixture; exact kernel read syscall-entry tracing is not claimed.
- `qualification/rea_public_verify_filesystem_v1`: original Rust/native-core
  file policy comparison, valid public configurations, and explicit invalid
  configuration rejection, with the full roots and error domains preserved.

These development captures bind a reassembled executable that reused unchanged
compiled images. They explicitly do not qualify a complete fresh build. The
public271 admission and CI drivers separately require the ordinary fresh build,
its complete current source binding, the actual same executable, the original
retained route and health checks, and the new REA public/lifecycle/file gates.
Old historical readers, assertions, budgets, and their original evidence keep
their original identities and scopes.
