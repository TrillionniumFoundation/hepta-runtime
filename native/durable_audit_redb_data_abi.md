# Durable Audit: fixed redb 4.4.0 data ABIs

These five pure HIA modules implement the pinned checksum, Archive Entry codec,
database header, page accessor, and table-definition data operations. They use the
existing six-argument native flat ABI: input pointer/length, output pointer/capacity,
and private workspace pointer/length. The return value is the written byte count,
`0xffffffff` for an invalid private frame, or `0xfffffffe` for insufficient
capacity. No module performs a syscall, accepts a public file descriptor, starts
a transaction, or grants access to an Audit directory.

All frame integers are unsigned little-endian 64-bit words unless a field is
explicitly specified otherwise. Signed FileStamp fields retain their two's-
complement i64 bits. Magic values are exactly eight ASCII bytes. Reserved bytes
and words must have the values specified by the entry function. Input, output,
and workspace are the distinct, bounds-checked buffers of a verified native
owner; arbitrary overlapping or forged native pointers are outside this ABI.
No caller may alter an active owner's workspace.

## Fixed source and compiler domains

The redb crate is the complete original `redb-4.4.0.crate`, 421,965 bytes,
SHA256 `39178e0a867f9e3eaa6292a4ab1dd3613f2519c5b564341e1e7b29b270736cc4`.
The reference retains all 92 crate files and appends only explicit QA exports.
It uses Rust 1.95.0, the original release options (opt-level 3, fat LTO,
one codegen unit, panic abort, stripped symbols, overflow checks disabled),
and the exact original libc/dependency artifacts and features. This crate
component profile is recorded separately from the complete original Runtime
362-package / 360-registry graph.

The XXH3 / Entry qualification is a separate original-data extraction profile:
it compiles the complete recorded original data functions against the actual
full-graph dependency artifacts. Its wrapper uses opt-level 3, disabled debug
assertions and overflow checks, and panic abort for the oracle. Its three
original test methods run in the explicit test build. This is not reported as
a whole-crate Runtime build; each actual compiler command is retained.

The HIA images are compiled with Hepta
`d3e2c90173cf733e42b299d0c4274df4b593a12f` and original B3 SHA256
`bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0`.
Composition JSON files record the complete author inputs, original source pins,
and imported HIA function identities. Python authors and qualification adapters
are development tools; the data operations execute in the actual HIA images.

## XXH3-128

Module: `durable_audit_redb_xxh3.hepta`; workspace: at least 512 bytes.

The request is `HRAH3Q01`, operation 1 at offset 8, seed at 16, payload length
at 24, and the exact payload at 32. The payload length must match the complete
input. There is no additional module-level payload cap.

The 32-byte response is `HRAH3R01`, status zero at 8, hash low word at 16,
and hash high word at 24. Seed zero is the original redb checksum. The complete
original scalar hash128_with_seed behavior, including long inputs, is retained.
The imported original algorithm's MIT license is retained in
`scripts/durable_audit_redb_xxh3_license.txt`.

## Archive Entry / FileStamp / HAR1

Module: `durable_audit_archive_codec.hepta`; workspace: at least 16,384 bytes.

The request is `HRAACQ01`, operation at 8, exact payload length at 16,
reserved zero at 24, then payload at 32.

| Operation | Input and result |
| --- | --- |
| 1 | Original Entry JSON (map or sequence) to the typed Entry representation |
| 2 | Compact HAR1 to the typed Entry representation |
| 3 | Original Entry JSON to compact HAR1, with original tool then identifier validation |
| 4 | Original view: HAR1 when its magic is present, otherwise legacy Entry JSON |
| 5 | Exactly 72 raw big-endian FileStamp bytes to ten typed words |

This imports the complete existing Record parsing functions without applying
the unrelated read_record file-size bound. Unknown or repeated fields, sequence
length, JSON number types, escaped field names, u128 timestamp precision, i64
timestamp fields, trailing data, and original validation order remain explicit.

All responses start with `HRAACR01` and status at 8. Nonzero diagnostic responses
are 32 bytes:

| Status | Original data failure |
| --- | --- |
| 1 | HAR1 magic, total length, or tool-length shape |
| 2 | HAR1 elapsed flag or nonzero absent elapsed value |
| 3 | HAR1 state |
| 4 | HAR1 tool bytes |
| 5 | Entry / Record / FileStamp JSON or trailing data |
| 6 | Tool validation during compact encoding |
| 7 | Request or owner identifier validation during compact encoding |
| 8 | FileStamp input length |

Successful typed Entry output has a 240-byte header followed by the three decoded
UTF-8 strings. Offsets 16/24/32 hold state and accepted time low/high words;
40/48 hold elapsed presence/value; 56 is the exact output length.
Request-id, owner and tool offset/length pairs are at 64/72, 80/88 and 96/104.
The ten FileStamp words are at 128 through 200:
device, inode, mode, uid, links, length, modified seconds/nanoseconds,
changed seconds/nanoseconds. Mode and uid retain the original u32 domain.
State is unknown=0, completed=1, failed=2.

Operation 3 returns payload length at 16 and the compact bytes at 32.
HAR1 is four magic bytes, two 32-byte binary identifiers, a 16-byte big-endian
accepted timestamp, one elapsed flag, eight elapsed bytes, one state byte,
72 FileStamp bytes, one tool-length byte, and 1..64 tool bytes.
Its length is exactly 167 plus tool length. Operation 5 returns 112 bytes
with the ten FileStamp words at offsets 32 through 104.

## Header and commit-slot data

Module: `durable_audit_redb_header.hepta`; workspace: at least 2,048 bytes.

The request is exactly 352 bytes: `HRAHDQ01`, operation at 8, the fixed original
4096-byte page size at 16, actual file length at 24, and all 320 original
header/slot bytes at 32. Operation 1 performs the original finalize selection
and layout checks. Operation 2 performs the original non-repairing primary-slot
admission; it does not silently select or repair another slot.

A successful 512-byte `HRAHDR01` result has status zero and the fields below,
followed by the 320 canonical header bytes at offset 192.

| Offset | Field |
| --- | --- |
| 16, 24, 32 | Selected primary, recovery flag, two-phase flag |
| 40, 48, 56 | Page size, region-header pages, maximum region data pages |
| 64, 72 | Complete regions, trailing data pages |
| 80, 88 | Needs recovery; original kept-slot/layout condition (2 for operation 2) |
| 96, 104 | Original primary / secondary checksum-corrupt flags |
| 112, 120 | Never committed; finalized file length (0 for operation 2) |
| 128, 136 | Slot 0 / slot 1 transaction ids |
| 144, 152 | Slot 0 / slot 1 checksum-corrupt flags |
| 160, 168 | Serialized header length 320; format version 3 |

Corrupt slots are copied verbatim. Good slots normalize the original boolean
and PageNumber reserved bits and recompute their complete checksum. The original
two-phase primary rule, non-two-phase fallback/newer-secondary rule, clean
truncation rejection, and unclean layout reconstruction are unchanged.

Error responses are 32 bytes with status at 8 and the two original typed
diagnostic operands at 16/24. Statuses 1..15 respectively identify magic,
page size, region maximum, region-header maximum, trailing region size,
region count, legacy version 1/2 upgrade, unsupported version, maximum file
length, minimum file length, unrepresentable layout, clean truncation,
two-phase primary corruption, both slots corrupt, and non-repairing primary
corruption.

## Leaf / branch page data

Module: `durable_audit_redb_page.hepta`; workspace: at least 512 bytes.

The request is `HRRBPG01`, operation at 8, key/value fixed widths at 16/24
(`u64::MAX` means variable), query length at 32, entry index at 40,
page length at 48, reserved zero at 56, page at 64, and query immediately
after the page. Widths are either absent or u32. Page length is at least four.
Only operation 3 permits a nonempty query.

| Operation | Exact data profile |
| --- | --- |
| 1 | Original used-prefix checksum and structural errors |
| 2 | Original leaf entry or branch child/key accessor |
| 3 | Original byte-lexicographic binary search / branch child selection |

Output is exactly 128 bytes, `HRRBPR01`. Statuses are 0 success, 1 unknown
page kind, 2 zero-entry checksum input, 3 missing terminal end offset,
4 used end beyond page, 5 accessor None, and 128 original fatal accessor
behavior. The malformed fatal domain is distinct from recoverable corruption
and from an absent key. No caller may translate status 128 into a successful
empty lookup or generic redacted unavailable response.

| Offset | Field |
| --- | --- |
| 16, 24 | Page kind; entry count |
| 32, 40, 48 | Used end; checksum low/high |
| 56, 64 | Found flag; actual entry/child index |
| 72, 80 | Key start and length relative to the page |
| 88, 96 | Value start and length relative to the page |
| 104, 112, 120 | Normalized child PageNumber; child checksum low/high |

Unused fields remain zero. The comparator here is exactly the &[u8] data
profile. It does not claim the separate &str or typed allocator-key comparison
domain. A Btree get does not automatically become a full checksum verification:
those original operations have different error order and are separate consumers.

## Table definitions and Audit schemas

Module: `durable_audit_redb_table.hepta`; workspace is unused.

The request is `HRTBDQ01`, operation at 8, role at 16, exact definition length
at 24, then all original definition bytes at 32. Operation 1 normalizes the
definition and requires role zero. Operation 2 also runs the original
check_match for one of the five fixed Audit schema roles:

| Role | Table | Original key/value types |
| --- | --- | --- |
| 1 | receipts | &[u8] / &[u8] |
| 2 | compact_identity_set | &[u8] / u8 |
| 3 | owner_time_id | &[u8] / &[u8] |
| 4 | owner_state_tool_counts | &[u8] / u64 |
| 5 | binding | &str / &[u8] |

All alignments are one. The fixed values are one byte for role 2 and eight for
role 4; all remaining widths are variable. The exact check order is kind,
key alignment, value alignment, both type identities, key width, value width.

The response is `HRTBDR01`. Fatal definitions produce exactly 32 bytes,
status 128. Otherwise the response is 192 plus original definition length,
with canonical original as_bytes output at 192, even if schema matching fails.
Statuses 0..6 are success, multimap mismatch, key alignment, value alignment,
type identity, key fixed width, and value fixed width.

| Offset | Field |
| --- | --- |
| 16, 24 | Table kind; table row count |
| 32 | Root present |
| 40, 48, 56, 64 | Root page, checksum low/high, root logical length |
| 72, 80 | Key fixed-width presence/value |
| 88, 96 | Value fixed-width presence/value |
| 104, 112 | Key/value alignment |
| 120, 128 | Key TypeName original-relative offset/length |
| 136, 144 | Value TypeName original-relative offset/length |
| 152, 160 | Definition length; requested role |

Current table kinds are 3 and 4; original legacy kinds 1 and 2 remain fatal.
TypeName classification 1..4 and strict UTF-8 are retained, including empty
names and embedded NUL. Boolean and absent-field normalization matches the
original serializer rather than copying unnormalized reserved values.

## Actual qualification and limitations

| Group | Complete observed inputs / calls | Result |
| --- | --- | --- |
| XXH3 and Entry codec | 17,121 inputs / 17,141 HIA calls, plus the original three data/checksum methods | PASS |
| Header | 17,502 inputs / 17,527 HIA calls | PASS |
| Page | 5,769 normal + 321 isolated malformed / 6,105 HIA calls | PASS; 159 actual original SIGABRT cases retained |
| Table | 9,516 normal + 534 isolated malformed / 10,066 HIA calls | PASS; 514 actual original SIGABRT cases retained |

The page first comparison genuinely exceeded the original 180-second deadline
while the host's apport core-dump pipe processed panics. All original artifacts
and the later /proc cleanup confirmation are preserved. The successor makes
only the QA oracle nondumpable after exec; it keeps the original panic-abort
signal, exact inputs, 3-second isolated deadline and 180-second complete deadline.
A real before/after case verifies the same SIGABRT and identical panic tail.
The original library and HIA bytes were reused.

The first table HIA compile genuinely failed on an overfull block argument list.
The author was factored into smaller helpers; the compiler's original limit
was preserved. A later static source review also corrected fill_range counts
before the successor's first actual behavior run. Every prior source and failure
remains in the complete evidence.

The data layer does not qualify redb file ownership, transaction isolation,
write ordering, recovery, allocator/COW changes, migrations, cursor snapshots,
the live index/cache, or any of the ten public Durable handlers. Those remain
the responsibility of the subsequent held-file owner and public integration.
