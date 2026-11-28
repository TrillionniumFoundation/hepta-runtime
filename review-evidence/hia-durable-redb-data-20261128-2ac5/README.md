# Native redb data operations for Durable Audit

Five pure HIA modules now implement the pinned redb 4.4.0 XXH3-128 checksum,
original Archive Entry/FileStamp/HAR1 data codec, database header and slot
selection, original leaf/branch page accessors, and original table definitions
with all five Audit schemas. The private ABI document records exact frames,
normalization, error priority, recoverable errors and the separate original
fatal domain. The original MIT checksum/page/type attribution is retained.

The checksum/codec comparison passed 17,121 inputs and 17,141 native calls.
The original two data-codec test methods and original checksum method also passed.
Header comparison passed 17,502 inputs and 17,527 native calls. Page comparison
passed 5,769 normal inputs and 321 isolated malformed inputs (6,105 native calls);
159 original malformed inputs actually produced SIGABRT. Table comparison passed
9,516 normal and 534 isolated malformed inputs (10,066 native calls), including
514 actual original SIGABRT cases. All compared complete output bytes match.

The data extraction reference uses complete original data functions and actual
full-graph dependency artifacts. Header/page/table references each retain the
whole 92-file original redb crate and exact libc artifact; only explicit QA
exports are appended. Their original release options, compiler 1.95.0, panic
abort, feature identities and crate hash remain fixed. Neither profile is
misreported as the entire Runtime application. Actual compiler commands, source
prefix proofs, dependency identities and complete rlibs/executables are retained.

The original page comparison exceeded its unchanged 180-second ceiling after
279 of 321 malformed observations while apport handled core-dump pipes. Its
failure, initial adopted-child observation and later actual /proc cleanup
reconciliation are preserved. The successor only makes the QA executable
nondumpable after exec. A real old/new case preserves SIGABRT and exact panic
tail. The original library, HIA image, all cases, per-case 3 seconds and total
180 seconds remain unchanged; the full successor passed in 6.735 seconds.

The first table HIA compile failed at the original block-argument bound.
The author was factored into helpers, and a static pre-execution correction
fixed three fill_range count operands. The original compiler was not relaxed.
The successor reused the completed original Rust library/oracle, compiled HIA
in 1.621 seconds and passed the complete table comparison in 6.589 seconds.
Every prior author, generated source, actual failure and follow-up is retained.

The Desktop archive preserves all six complete attempted construction and
qualification roots, including both genuine failures, actual images, complete
Rust crate/dependency inputs, reference artifacts, complete corpora and raw
results. It holds 4,439 files and 353,145,341 logical bytes in 2,188 objects.
The independent Mac readback verified every archive member and reconstructed
every logical file. The extra stream preserves all original Mac authors,
preparations, core-dump diagnostics, drivers, fixed crate archive and complete
source inputs. Exact existing objects are referenced by original archive,
logical path, ordered chunk hashes, file size and whole SHA256.

These are data components. Held-file locking, cursor snapshots, allocator/COW
state, transaction ordering/recovery, migrations, the live index/cache and all
ten public Durable handlers are continuing work and remain unqualified here.
