# Native inventory page rendering

`native/process_list_page_render_v1.hepta` supplies the pure page-construction
portion of `jobs_inventory_cache::render_with_lease` from Runtime
`2a105572947b31bf86f1d6d6adeaf6fcbadd4b25`. It selects the slice after an existing
identity, constructs the complete 19-field inner JSON page, builds the strict or
captured next cursor and shrinks the selected end by one row until the actual
outer MCP wire extent is at most 65,536 bytes. Success preserves the original
`(text, has_more, selected_count)` meaning.

The input is an already-validated snapshot projection. The original source
owner has finished complete record validation, host filtering, the selected
`u128`-to-JSON timestamp range check and unique ascending identity ordering.
The previous cursor owner has admitted the optional limit: absent means 128,
and an explicit limit is 1–128. Neither admission is silently moved after page
selection. The renderer does not inspect files, create snapshot tokens or
fingerprints, validate snapshot authority, consume pending work or renew leases.

## What executes in HIA

All page fields, row fields, integer formatting, string escaping, cursor lookup,
next-cursor formatting and the shrinking loop execute in HIA. Rows are supplied
as typed scalars and raw UTF-8 strings, not pre-rendered row JSON. The qualified
wire owner's `escaped` and `hex_digit` functions are imported with exact inverse
AST checks. The same imported escaping operation measures how each inner JSON
byte contributes to the enclosing MCP string. The outer envelope is the pinned
SDK's 79-byte empty successful text result, including `resultType:"complete"`.

The native writer stops retaining a candidate once its wire extent exceeds the
cap. It can then try the next smaller row slice without allocating the oversized
candidate. This preserves the original decision because every following emitted
byte has positive wire cost and all typed source values have already been
admitted. It never returns a truncated page.

The existing lease has two explicit representations:

| Representation | Serialization owner | Purpose |
| --- | --- | --- |
| Normal lease shape | HIA | The original anchor, remaining time, renewal count, TTL and captured/strict policy are emitted from typed fields |
| Arbitrary original `serde_json::Value` | The existing canonical lease projection, then HIA page assembly | Preserve the renderer's complete lease-argument domain, including null, arrays, objects and an oversized lease with zero rows |

For the second form, the caller supplies the exact compact JSON bytes of
`serde_json::to_vec(&lease)` for that existing value. These bytes are one metadata
value, not an already-rendered page. This component does not claim ownership of
arbitrary `Value` serialization. Qualification obtains this fragment from the
actual pinned Rust serializer and binds its complete bytes in each original
observation and its digest in each native observation. HIA copies the fragment
into its page while measuring the real outer escaping cost.

## Native ABI

Entry `f0(readbuf input, mutbuf output, mutbuf workspace) -> u32` uses distinct
valid HIA loans. All text is valid UTF-8 from the existing typed Rust/HIA state
projection. The renderer does not add a UTF-8 decoder or re-authorize the state.
The caller keeps the input loan and its source authority alive for the operation.

The input starts with a 280-byte little-endian header, followed by one 64-byte
descriptor per row and then the borrowed text/metadata bytes. Nonempty spans
must start after the complete descriptor table. Zero-length spans may use offset
zero. The renderer checks every span before it reads row data and checks strict
ascending identity order; malformed framing is distinct from original public
semantic errors.

| Header offset | Field |
| ---: | --- |
| 0 | Eight bytes `PJPRQ001` |
| 8 | Effective admitted limit, 1–128 |
| 16 | Captured membership present, 0 or 1 |
| 24 | Explicit validation interval present, 0 or 1 |
| 32 | `after` present, 0 or 1 |
| 40, 48 | `after` byte offset and length |
| 56 | Selected snapshot row count |
| 64, 72 | Existing token byte offset and length |
| 80, 88 | Existing fingerprint byte offset and length |
| 96 | Original source-record count, which can exceed filtered row count |
| 104, 112, 120, 128 | Normal lease anchor, remaining milliseconds, renewals and TTL seconds |
| 136, 144, 152 | Snapshot observation: started, completed and elapsed milliseconds |
| 160, 168, 176 | Content observation: started, completed and elapsed milliseconds |
| 184, 192, 200 | Explicit source validation interval, used only when present |
| 208, 216, 224, 232, 240 | Membership capture: started, completed, elapsed, gate wait and gate held milliseconds |
| 248 | Lease representation: 0 normal typed shape, 1 exact canonical JSON fragment |
| 256, 264 | Canonical lease fragment byte offset and length; length zero in representation 0 |
| 272 | Reserved, zero |

Each row descriptor begins at `280 + 64 * index`:

| Row offset | Field |
| ---: | --- |
| 0 | Previously admitted creation timestamp as `u64` |
| 8 | Original execution mode: 0 isolated, 1 operator |
| 16, 24 | Identity byte offset and length |
| 32, 40 | Host byte offset and length |
| 48, 56 | Launch-state byte offset and length |

The workspace requires 65,608 bytes. The first 16 bytes hold per-candidate
counters, bytes 16–63 remain unused, payload construction starts at offset 64,
and the fixed tail contains the imported escaping scratch. Workspace beyond
65,608 remains unchanged. Failed or discarded candidates may leave scratch
bytes in the workspace; they do not reach the output.

The result is a 64-byte header followed by the exact inner page text on success:

| Result offset | Field |
| ---: | --- |
| 0 | Eight bytes `PJPRR001` |
| 8 | Status: 0 success, 1 original cursor unavailable, 2 original page budget error |
| 16 | Start index in the original sorted snapshot |
| 24 | Number of selected rows |
| 32 | `has_more`, 0 or 1 |
| 40 | Inner page text byte count |
| 48 | Exact outer MCP wire byte count |
| 56 | Number of candidate slices tried, including the successful slice |

Success returns `64 + text_bytes`. Original semantic errors return 64, with
all fields after status zero. Error 1 is `inventory cursor unavailable`.
Error 2 is `one durable job identity exceeds the inventory page budget`;
the original wording also applies when a zero-row page is oversized.

`0xffffffff` means invalid internal framing, `0xfffffffe` means insufficient
caller output capacity and `0xfffffffc` means insufficient workspace. All such
preflight refusals preserve the complete output. Every call preserves input,
buffer guards and the unused output tail. Workspace capacity is checked before
page lookup; the original semantic error order is preserved within an admitted
ABI invocation.

## Reproduction and independent comparison

The two companion components and their scripts are required at the existing
`public_process_list_page_v1` and `native/process_list_page_{cursor,wire}_v1`
paths. Their frozen source files are imported or compiled without modification.

```sh
python3 -I -B hia/authoring/public_process_list_page_render_v1/author.py \
  --runtime hia --hepta /absolute/Hepta \
  --output /absolute/new-page-render-source

python3 -I -B hia/authoring/public_process_list_page_render_v1/qualify.py \
  --hepta /absolute/Hepta --runtime-source /absolute/hepta-runtime \
  --compiler /absolute/current-cold/B3.image.bin \
  --source /absolute/new-page-render-source/process_list_page_render_v1.hepta \
  --output /absolute/new-page-render-qualification
```

Use the same explicit e44/B3 qualification pair documented by the companion:
Hepta `e44c2b640af1dd02b7b45462ace6a0e8f85b9551` and B3 SHA-256
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.
The complete Hepta source must be clean. The existing custody helper checks the
original support contract and actual source closure before and after execution.
Qualification also captures its driver, helpers and Rust template at entry and
checks all of them again before recording success.

`reference.py` extracts the complete original `render_with_lease` body unchanged
from its pinned Git object. It also extracts the original row, interval and
execution-mode definitions. `reference.rs.in` supplies typed snapshot projections
and the original displayed error boundary; it does not simulate filesystem,
cache or lease authority. The oracle builds with Rust 1.95.0 and the companion's
checked manifest/lock. All 102 dependency identities and direct SDK features are
checked against the original Runtime declarations. Cargo builds offline with a
locked graph; the exact crates must already be in the build host's Cargo cache.

The campaign compares complete inner text bytes, `has_more` and selected row
count with that unchanged original renderer. Every successful HIA payload is
then passed directly to the actual HIA wire image and compared byte-for-byte
with the real SDK result. Separate native cursor→renderer→wire traversals follow
the newly generated cursors until all snapshot identities have been observed
exactly once. These traversals use a fixed observed snapshot; they are not
stateful lease, restart or public MCP routing tests.

The test corpus includes first/middle/last/missing cursors, empty snapshots,
default and boundary limits, 128-row shrinking, all U+0000–U+00FF scalars,
Unicode boundaries, `u64` projection edges and arbitrary lease values. Exact
wire-budget cases are calibrated using actual original SDK observations, then
exercise 65,535/65,536-byte success and the next byte's refusal. ABI controls
cover malformed headers, spans, ordering, short buffers and untouched guards.

### Observed native qualification

The recorded e44/B3 campaign passed 729 original semantic comparisons: 563
successful pages and 166 original errors. It also passed 381 ABI controls and
four complete cursor→renderer→wire traversals. Each traversal returned all 17
identities in six pages, both for strict and captured membership and for
requested limits 3 and 128. Every successful page's complete text, continuation
flags, count and outer wire bytes matched the unchanged original.

The actual native call counts were 1,134 renderer calls, 20 cursor calls and
587 wire calls. Eighteen semantic cases retained an explicit original canonical
lease projection. The source contains 67 functions, 220 blocks and 2,385
operations, within the unchanged source-authoring module budgets; two imported
wire functions retain their exact inverse AST identities. Reports and emitted
machine code are separate qualification artifacts, not source declarations of
production readiness.

An initial qualification attempt stopped before native semantic comparison
because Python `splitlines()` treated valid Unicode line separators inside JSON
strings as record boundaries. The reference reader was corrected to split only
the Rust writer's LF delimiters. The failed attempt remains separate evidence;
the HIA renderer source was unchanged for the successful campaign.

## Remaining integration boundary

The current public dispatcher and installed worker remain unchanged. This owner
needs to be composed after the existing complete snapshot/source checks and the
lease publication fence. A rendering refusal must remain before the original
lease commit, exactly as in `consume_validation`. The original pending-work
ownership, cancellation, restart and filesystem validations remain necessary.
Public registration or production flags require the original stateful inventory,
MCP routing and restart tests after real integration; local native equivalence
does not establish those properties.
