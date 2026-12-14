# Owned HIA stage 2: HSIX to source-map report JSON

This module consumes a complete native `HSIX0001` packet and produces compact source-map report JSON. HIA performs the query, builds every embedded source's UTF-16 line index, computes content identities, assembles the report container, and invokes the complete indexed report encoder. The observer only supplies opaque buffers and runs the image.

It accepts indexed and regular-root maps represented by native SMIX, preserving the SMIX indexed flag. It does not accept the older kind-0 HSRP carrier.

## Frozen implementation

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| HIA source | 388377 | `ec5d59a69f122d19bd74c8067d0b707a82502db72d56c3f0fcb3a8f6a2564e34` |
| Owned ELF object | 456488 | `7acd2695e9068acba293087496f3c431ba82ba9bb6febfbadf417735e557ba06` |
| Linked image | 464144 | `9588fe8913176b90647878f3cc93f101f677a1fa3dadb431298820939a36097b` |

The source has 83 functions, 1138 blocks and 7009 operations, with at most 14 block parameters. Original guards remain 128 functions, 1536 blocks, 8192 operations, 256 blocks per function and 16 block parameters. All 63 frozen report/request/query/content functions are retained; the author checks reverse-renaming equality against every original function. No original instructions or functions are removed.

Authoring, VM and compilation use Hepta `09b54a915d22d268cb8912600b91783923da9c87`. Compilation uses unchanged development B3: 646696 bytes, SHA256 `6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3`. Manifests pin 51 author/build files and 57 files including the original VM ledger. This does not establish compatibility with another Hepta revision or production compiler qualification.

The original `selfhost_elf` profile emits a closed Linux x86-64 object. Ordinary linking produces a shared image with only `calloc` and `free` imports and the `f0` export. The observer checks closed symbols, no initializers/search path/interpreter, no writable-executable load, non-executable stack, RELRO and immediate binding. Libc allocation remains a platform dependency.

## Input and output ABI

Entry: `f0(readbuf input, mutbuf output, mutbuf workspace) -> u32`. Workspace must contain at least 256 bytes. Words are little-endian unsigned 64-bit integers.

`HSIX0001` begins with a 256-byte header:

| Word | Meaning |
| --- | --- |
| 0 | Eight-byte magic `HSIX0001` |
| 1 | Version 1 |
| 2 | Exact complete packet size |
| 3 | Kind 1 |
| 4, 5, 6 | Position present, one-based line, column |
| 7 | Zero |
| 8, 9 | Request HSRO offset 256, size 192 |
| 10, 11 | SMIX offset 448, exact SMIX size |
| 12–31 | Zero |

The actual 192-byte request HSRO and complete native SMIX follow contiguously. Position values use the validated unsigned 32-bit domain. Total input must contain 704 through 33554432 bytes. HIA checks the header, SMIX tables/pool, UTF-8, declared content counts and global budgets before making derived buffers.

Success output is `HSRJ0001`: a 32-byte header containing magic, version 1, exact JSON byte count and zero, followed by compact JSON. The tail remains unchanged. Every refusal preserves the entire output buffer.

For workspace of at least 256 bytes, refusals store a 64-byte `HSPERR01` record: magic, phase, complete code, position, field, item and two zero words. Return value is `(phase << 16) | (code & 65535)`. Short workspace returns `917505` without writing it.

| Phase | Meaning |
| --- | --- |
| 6 | Unexpected query component refusal |
| 7 | Content-index refusal |
| 8 | Content identity refusal |
| 9 | Report refusal, including original codes 16, 17 and 18 |
| 14 | Private frame, extent, counter or capacity invariant |
| 15 | Allocation failure; code 1, local allocation ordinal in the field slot |

Query coincidence overflow is retained until the report applies the original offset-before-query-before-response error priority.

## HIA ownership and semantics

Three resource scopes coordinate the query, report packet and per-source content work. A generated position causes HIA to copy all actual sorted mapping rows into the original query component's input. HIA then creates a kind-1 HSRP packet, copies the complete native HSRO/SMIX, and frames the original SMIX mapping rows without reinterpretation.

For every present source content, HIA runs the complete content component with prior line count zero and query disabled. It checks the observed line/UTF-16 counters against SMIX, copies the actual line table, invokes the complete request/SHA component on the content bytes, and copies its actual HSRO. Absent and empty contents remain distinct.

HIA passes the completed owned packet to the complete indexed report encoder. Its original escaping, declaration arrays, mapping/query representations, section paths, local indexes, paging and response-size checks remain intact. Temporary owners and loans are threaded through all control-flow edges and released on component refusals and allocation failures.

## Active evidence

The portable recipe actually reauthored and compiled the frozen source and reproduced the same linked image, then ran:

| Observation | Cases |
| --- | ---: |
| Native component calls | 150 |
| Retained actual original Rust report references | 40 |
| Private ABI/capacity/invariant controls | 110 |
| Original 10M VM candidates and ledger observations | 142 |
| Complete native/VM output and workspace comparisons | 141 |
| Official step-budget stops | 1 |
| VM allocation-failure controls | 43 |
| VM allocation baselines | 2 |

The sole budget stop is `query-256`, at step 10,000,001. Its partial VM buffers and original budget ledger are retained and excluded from completed comparisons. The other eight cases were selected as native-only because of size: sources-16384, names-16384, mappings-200000, embedded-lines-million, the three response-quota boundaries, and private-over-32mib-hsix. They are not VM successes.

Completed VM observations use unchanged Hepta09, 10,000,000 steps, 128 MiB owned heap, call depth 128 and distinct negative external roots. They call the original execution-ledger validator, compare complete buffers, leave no live owners/local loans and have balanced allocations/frees. Every declared official input and loaded module is checked; captured inputs are checked again after execution.

The two allocation baselines have 23 nonempty allocation attempts with a query and 20 without one. Every fail-at position is exercised using the original VM mechanism. The no-query path also creates a zero-size owner, which correctly consumes no allocator-failure attempt. All 43 failures return phase 15/code 1, preserve output and release all prior owners/loans. This is VM allocation-failure evidence; native allocator failure was not injected.

Initial extended-fuel raw VM observations and failed harness attempts are historical evidence. They are not relabeled as strict 10M successes. The active source and native image are unchanged. Reproducing the same corpus does not add distinct semantic coverage or fresh original Rust calls.

This component gate copies already observed native HSRO/SMIX bytes into its input and retains actual original Rust report bytes. It does not execute the first owned image. Separate pipeline evidence executes both images and the complete 19,492,292-byte HSIX boundary case; those calls are not folded into the counts above.

## Observation profile and reproduction

The independent owned application observer permits source buffers up to 64 MiB, output up to 1 MiB plus 32 bytes, caller workspace up to 256 bytes, 384 MiB address space and 10 CPU seconds. The HIA entry applies the narrower 32 MiB HSIX limit. Its internally owned report packet is bounded by 64 MiB. This explicit application profile does not change compiler or VM guards, and must not be described as the earlier 1 MiB borrowed-buffer observer.

Run with explicit dependencies:

```sh
python3 -I -B reproduce_stage2.py --hepta /path/to/Hepta09 --compiler /path/to/B3.image.bin --report-indexed-package /path/to/source_map_v1/report_indexed --output /new/empty/output
```

The recipe checks `INPUTS.json`, safely extracts only the needed original/native fixture files from the already published indexed report archive, reauthors all functions, builds through unchanged B3 and the closed ELF profile, checks byte identity, and runs the native/strict-VM and allocation-failure gates. It does not invoke Rust or regenerate semantic fixtures with Python.

`evidence` contains the active results, full native buffers/receipts, every VM ledger, allocation-failure buffers, compilation/reproduction receipts and bounded historical records. The native-cases archive retains the original 150-case input/output/workspace observations and their receipts. Every native input/output/workspace/code is checked equal to the active fresh gate. Current native receipts, VM ledgers and budget partial buffers are stored separately in current-observations, without duplicating large buffers. The historical result is history/raw-100m-result.json and must not be used as strict VM evidence. The original report fixture archive remains an explicit dependency rather than a duplicate copy.

This development module is not registered as a public route. Production qualification, whole-runtime replacement and permission to remove the old stack remain false.
