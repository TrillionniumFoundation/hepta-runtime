# Full-string native pending transition

This component carries the complete UTF-8 strings accepted by the original
archive record codec into HIA. The v1 wire decoded request/owner IDs and limited
tools to valid ASCII. That representation cannot retain malformed IDs, NUL,
Unicode or long suffixes that still participate in the original equality and
immutable-identity decisions for legacy JSON records.

The reference is the unchanged production source at Runtime
`17ad19473e54624f2acde224a7e4fed66b24b0b6`. The author also binds the complete
reviewed consumer at `8e967256058165e388d79595d3e76fa8c9833fa4`. Run that historical
author against a separate checkout of 8e, rather than this changed consumer.
The recorded source-author preflight used Hepta d5d7e279; the actual native build
used the separately identified, retained 7404591a HIA compiler.

## Original decisions and owner boundary

Select the explicit build profile
`HEPTA_HIA_PENDING_VIEW_PROFILE=native-pending-v2`. HIA validates the pending
request ID and lookup key before the original redb read. Invalid ID length,
invalid ID characters and key mismatch therefore retain their precedence over a
stored JSON decoding error or an absent row. The original codec decodes the row
before the transition is invoked.

The transition keeps this order: identical complete record and stamp; immutable
owner/tool/full-u128 timestamp identity; terminal-to-unknown keep; other terminal
conflict; original old and new state/tool-key validation; delta and entry
publication. An identical legacy record can be retained before validating its
owner or tool. Tool/owner validation errors keep their original order, including
when both fields are malformed. Zero-valued state/tool map entries remain
present for same-state or stamp-only replacements.

There is no v2 eligibility predicate that returns legacy strings to the Rust
transition and no Rust retry after a native refusal. The existing owner retains
transactions, JSON decoding, locks, the 128-record cohort, deadlines, original
file verification and the final content/watch fences. Reference and v1 builds
remain separately selectable.

## Private borrowed-buffer ABI

The Linux x86_64 LP64 entry uses the existing six arguments: input pointer/length,
output pointer/capacity and workspace pointer/length. It returns a zero-extended
u32; workspace remains unchanged. All integer words are little endian.

| Request | Size | Purpose |
| --- | --- | --- |
| `HAPK0002` | 128 bytes | Pre-lookup request identity and key admission |
| `HAPD0002` | 400-byte header plus original UTF-8 payload | Complete transition |
| `HAPC0002` | 32 bytes | Checked u64 count plus complete signed i64 delta |

The key header contains version 2, original request-string byte length, a zero
reserved word, the 32-byte key and all 64 original request bytes when its length
is 64. Other lengths leave the request-byte area zero: the original length error
is already decisive. No owner/tool allocation or validation precedes row lookup.

The transition header contains version 2, old-record presence, complete wire
length and the key. Its new 168-byte record starts at offset 64, the old record at
232. Each record contains three offset/length pairs for complete request, owner
and tool strings; state; both u128 timestamp words; elapsed-time presence/value;
and all ten file-stamp words. Strings appear in new request/owner/tool then old
request/owner/tool order, with canonical contiguous ranges, no overlap, no gaps
and no trailing bytes. An absent old header is zero. There is no new static
string-length limit.

The complete response is 176 bytes:

| Offset | Bytes | Meaning |
| --- | --- | --- |
| 0 | 8 | `HAPDR002` |
| 8 | 8 | Status: success, key, identity, terminal, count, ID length, ID characters or invalid tool |
| 16 | 8 | Action: unchanged, terminal keep, insert, replace, count or key admitted |
| 24, 32, 40 | 8 each | Signed unknown/completed/failed state deltas |
| 48 | 8 | Signed tool delta |
| 56 | 8 | Adjusted count for the count action |
| 64 | 32 | Validated owner identity for emitted keys |
| 96 | 8 | Validated tool byte length |
| 104 | 64 | Tool bytes and zero padding |
| 168 | 8 | State-key presence bits 0..2 and tool-key presence bit 3 |

Malformed requests and insufficient output capacity are refused before any
output or workspace byte changes. The Rust adapter checks response status,
action, zero fields, masks, delta ranges and key shape before mutating any view
map. It checks the exact length, bytes and digest of the actual linked executable
symbol span, separately from the embedded data copy. Only Linux x86_64 with
64-bit pointers is admitted.

## Observed component qualification

`QUALIFICATION.json` preserves original author, compiler-build, native-call,
Rust-oracle and final-comparison receipts. Earlier native-only receipts retain
their original pending status; the subsequent comparison records completion.

The HIA source has 16 functions, 206 blocks and 750 operations. Its 55,436-byte
image was built by the retained byte-identical B1/B2/B3 compiler image from Hepta
`7404591ae8cbc57ea5bbdc1e36bd3aca1ff4a631`. The original guarded child retained
10-second CPU, 20-second wall, 256 MiB address-space, 8 MiB stack and 1 MiB
output/workspace limits. No hosted compiler ran in that native build.

The original guarded application observer executed 821 semantic requests and
66 malformed-ABI/capacity controls. Input stayed read-only, the image was sealed
executable, guard pages and private output sentinels remained active, and complete
workspace checks remained in place. Exact Rust 1.95.0 at commit
`59807616e1fa2540724bfbac14d7976d7e4a3860` then compiled six verbatim production
function bodies into a standalone oracle. Original compile/execution wall limits
remained 60/30 seconds. All 821 full 176-byte responses matched, including complete
owner/tool results and the key-presence mask. The corpus retains the 432 v1 cases
and adds pre-lookup, malformed legacy-string, decision-order and full-width cases.

The linked Rust tests include those exact 821 native inputs and actual Rust
outputs as pinned, bounded gzip fixtures. Seven test groups additionally exercise
real redb rows, legacy JSON, decode failures, absent rows, deadlines and native
memory refusals. These new linked-consumer tests and the complete Cargo matrix
require their own v2 candidate run; component comparison is not their result.

## Replay material and scope

`author.py` and `transition.pseudo` reproduce the source with the retained 8e
Runtime and the recorded source-author tools. `prepare_qualification.py` accepts
explicit `--runtime`, `--v1-prepared` and a fresh `--output`; it extracts original
functions from Git and extends the existing v1 `qualify.py prepare` corpus.
`run_original_oracle.py` takes the prepared source, exact Rust compiler and a
private output directory. `compare_original_native.py` verifies every source,
owner and output identity before complete byte comparison.

The original native drivers, requests, per-call inputs, outputs and diagnostics
are retained in the fully verified archive identified by `QUALIFICATION.json`.
Its layout and the original oracle input package supply the comparison script's
`--inputs` directory. A new qualification requires fresh private owners and
output directories; an uncertain historical job is never overwritten or replayed.

This is a candidate business component. Qualification of a newer compiler,
linked consumer, public route, installed service, complete runtime replacement
and removal of the old stack remain separate open gates.
