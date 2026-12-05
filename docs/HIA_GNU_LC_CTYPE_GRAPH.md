# Stateful GNU locale filename graph in HIA

This additive component implements the filename cache and successor graph used by GNU locale lookup. It does not activate a public Runtime route or claim that complete locale startup and conversion are finished.

The authority is the complete `intl/l10nflist.c`, `intl/explodename.c`, and `intl/loadinfo.h` at glibc commit `04e750e75b73957cf1c791535a3f4319534a52fc`. The reference builder verifies complete file lengths, SHA-256, and Git blob identities, then compiles both complete C implementation files without editing their function bodies. It serializes every filename node, the `decided` field, opaque data identity, and every successor in sorted-list order. It does not replace the graph with a flat sequence of candidate paths.

The HIA author retains the complete preceding twelve-function path module and proves exact source reconstruction. The two name-decomposition helpers use the same expressions with explicit owned metadata and scratch offsets. All lookup, directory iteration, mask ordering, cache insertion and mutations remain HIA. The normal build retains the original strict compiler, unchanged budgets, and the complete 35-module helper/load closure before compiling this additional module.

## Interface

All integers are little-endian u64. The input begins with a 64-byte `HGLGRQ01` header.

| Operation | Header after magic/version/operation | Payload |
| --- | --- | --- |
| 1: make or lookup | locale length, argz length, category length, allocate 0/1, zero | Exact locale bytes, NUL-terminated argz directories, category bytes |
| 2: record load state | current sorted node rank, decided 0/1, opaque data token, zero, zero | None |
| 3: promote or clear successor zero | current sorted node rank, target rank or zero, zero, zero, zero | None |

Ranks are one-based in the current sorted list. Zero denotes a null node. Locale and category spans exclude NUL; the directory argz must contain at least one entry and end in NUL. Empty entries and duplicate directories preserve their original meanings. The private mark and successor operations expose the state changes required by the enclosing original lookup algorithm; they are not filesystem or authority admission.

The result is `HGLGRS01` with a 64-byte header: magic, version 1, operation, returned rank or zero, node count, payload length, name mask (operation 1), and zero. Each node is encoded as four u64 fields (filename length, decided, opaque data identity, live successor count), the exact filename bytes, and the successor ranks including the terminating zero. The raw return equals the complete result extent.

The owned workspace persists across calls. A caller must keep each request immutable across growth retries and must finish the current operation before submitting another. Workspace growth uses the retained `0xffffffef` result and required extent at workspace offset 208; output growth uses `0xffffffee` and offset 216. Growth resumes construction without repeating a completed graph mutation. Resetting the entire owned workspace starts a distinct cache.

## Evidence and limits

The complete original campaign covers 2,760 calls in 39 persistent sessions, with 15,379 whole input/output/workspace native replays and 12,587 actual growth returns. It includes directory combinations through 64 directories, names exceeding 1 MiB, exact normalized-code-set ordering, duplicate and stringified-key collisions, failed-cache reuse, data-state updates, successor promotion, and malformed private frames. Every compared C graph field and every HIA buffer/guard matched. The original allocation-success domain is explicit.

The first native boundary trap caused by a stale absolute scratch-length offset is retained with the original C output and full input/workspace evidence. The author now changes both scratch origin and returned length together. The original 64 KiB observer destination failure for the wide graph is also retained; only that observer destination was enlarged, without changing HIA budgets or removing cases.

Complete `_nl_find_locale` environment/alias/archive policy, selected-code-set comparison, actual file-cache lifetime, conversion, allocator failure, and public hardware/network behavior remain separate work. Passing this graph component does not close those domains.

## Normal reconstruction

Run `authoring/host_observation/build_gnu_locale_graph_native.py --runtime ROOT --hepta STRICT_ORIGINAL_COMPILER --output NEW`. The output includes the complete predecessor build, this module's normal native manifest/image, a component identity, and source byte/mode/inode/mtime stability proof. Run the full original comparison with `tests/hia_native/host_observation_locale_graph_native.py`, passing the exact manifest and complete original reference-library SHA-256 values.
