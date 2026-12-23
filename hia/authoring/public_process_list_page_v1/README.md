# Native process-list page cursor and MCP wire owners

This directory supplies two HIA components for the existing paginated durable
job inventory. Their independent native qualification uses the original Runtime
`2a105572947b31bf86f1d6d6adeaf6fcbadd4b25` behavior. Neither component is registered
as a replacement for the public `process_list_page` route.

| Component | Complete local responsibility | Input supplied by the existing caller |
| --- | --- | --- |
| `native/process_list_page_cursor_v1.hepta` | Typed cursor/limit admission and original error order | Typed optional `u16` limit and optional UTF-8 cursor |
| `native/process_list_page_wire_v1.hepta` | Exact successful MCP text-result serialization and its 64 KiB wire cap | The already-rendered page text as a valid UTF-8 string |

## Cursor owner

`native/process_list_page_cursor_v1.hepta` implements the complete typed cursor
decoder used by `process_list_page`: the optional `u16` limit, strict namespace
cursor, captured membership cursor and pending validation cursor. The algorithm
comes from `checked_cursor`, `valid_token` and `config::valid_name` in Runtime
`2a105572947b31bf86f1d6d6adeaf6fcbadd4b25`.

The HIA owner preserves the original error order. Limits outside 1–128 and
cursors longer than 256 UTF-8 bytes fail before cursor parsing. Pending cursors
validate the complete decimal character sequence before checked `u64` conversion,
so a long overflowing number followed by a non-digit still produces the original
page error. A 64-byte lowercase hexadecimal token and the original 1–128-byte
ASCII name contract apply to both page forms. Leading decimal zeroes are retained
as valid input. Successful outputs borrow token/name ranges from the unchanged
input; token generation and snapshot authority stay with their original owner.

### Cursor ABI

Entry `f0(readbuf input, mutbuf output, mutbuf workspace) -> u32` accepts a
48-byte little-endian header followed by the original cursor bytes. The workspace
is not written. Input and output must be distinct, valid HIA loans.

| Header offset | Field |
| ---: | --- |
| 0 | Eight bytes `PJPCQ001` |
| 8 | Limit present: 0 or 1 |
| 16 | Typed limit value, 0–65535; ignored when absent |
| 24 | Cursor present: 0 or 1 |
| 32 | Exact number of cursor bytes after the header |
| 40 | Reserved, zero |

The caller supplies the result of the existing typed parameter projection.
The cursor therefore has valid UTF-8 when compared with the original Rust
`String` contract. Absent cursor requires an empty tail. Header validation is an
internal framing boundary, separate from public JSON/Serde validation.

| Result offset | Field |
| ---: | --- |
| 0 | Eight bytes `PJPCR001` |
| 8 | Status: 0 success, 1 original semantic error |
| 16 | Kind: 0 no cursor, 1 strict page, 2 captured page, 3 pending |
| 24, 32 | Token offset into the original input and token byte count |
| 40, 48 | Original page-name offset and byte count |
| 56 | Pending `u64` step, zero for other kinds |
| 64 | Effective limit, default 128 |
| 72 | Error identifier, zero on success |

Error identifiers 1, 2 and 3 denote, respectively, `invalid durable job inventory
page`, `invalid inventory cursor` and `invalid inventory step`. Semantic errors
zero every cursor field. A complete result returns 80. An output shorter than
80 bytes returns `0xfffffffe`; malformed framing returns `0xffffffff`. These
preflight refusals preserve the complete output. Output bytes beyond 80, all
input bytes and the complete workspace remain unchanged on every return.

## MCP wire owner

`native/process_list_page_wire_v1.hepta` implements the outer serialization used
by the original page loop:

```rust
serde_json::to_vec(&CallToolResult::success(vec![ContentBlock::text(text)]))
```

The input is the page's existing `text` string. It is already produced by the
typed page payload renderer and is valid UTF-8. This component does not validate
UTF-8 and does not generate the inner JSON page payload. Quotes and backslashes
in that existing payload are escaped once for the enclosing MCP string, exactly
as in the original expression.

The pinned `rmcp` 3.9.0 SDK emits the `resultType` discriminator before `content`:

```json
{"resultType":"complete","content":[{"type":"text","text":""}],"isError":false}
```

The empty result occupies 79 bytes. An early independent SDK comparison caught
and rejected a source candidate that omitted this discriminator; that candidate
and its failed comparison are not the delivered source. The delivered fixed
prefix, field order, text escaping and suffix match the actual SDK bytes.

### Wire ABI

Entry `f0(readbuf text, mutbuf output, mutbuf workspace) -> u32` consumes the raw
valid UTF-8 text bytes, without a framing header. Input and output are distinct
valid HIA loans. It measures the entire serialized result before writing output.

| Return | Meaning | Output behavior |
| --- | --- | --- |
| 79–65536 | Exact serialized MCP byte count | Those bytes match the original Rust serializer; the remaining output tail is unchanged |
| `0xfffffffd` | Serialized result would exceed 65536 bytes | Complete output unchanged |
| `0xfffffffe` | Caller output capacity is smaller than an otherwise admissible result | Complete output unchanged |

The wire cap takes precedence over caller output capacity. Every return preserves
the complete input and workspace. Strings can contain NUL and every other valid
Unicode scalar. The SDK's short escapes for backspace, tab, newline, form feed
and carriage return are preserved; other ASCII controls use lowercase `\u00xx`.
Quote and backslash are escaped, and other UTF-8 bytes are copied unchanged.

This component is suitable for the original page loop's wire-budget decision.
The caller still owns row selection, page payload generation, next cursor
construction and the original single-row-too-large error.

## Reproduction

From the repository root, with the explicit Hepta checkout available:

```sh
python3 -I -B hia/authoring/public_process_list_page_v1/author.py \
  --runtime hia --hepta /absolute/Hepta \
  --output /absolute/new-cursor-source

python3 -I -B hia/authoring/public_process_list_page_v1/qualify.py \
  --hepta /absolute/Hepta --runtime-source /absolute/hepta-runtime \
  --compiler /absolute/current-cold/B3.image.bin \
  --source /absolute/new-cursor-source/process_list_page_cursor_v1.hepta \
  --output /absolute/new-cursor-qualification

python3 -I -B hia/authoring/public_process_list_page_v1/author_wire.py \
  --runtime hia --hepta /absolute/Hepta \
  --output /absolute/new-wire-source

python3 -I -B hia/authoring/public_process_list_page_v1/qualify_wire.py \
  --hepta /absolute/Hepta --runtime-source /absolute/hepta-runtime \
  --compiler /absolute/current-cold/B3.image.bin \
  --source /absolute/new-wire-source/process_list_page_wire_v1.hepta \
  --output /absolute/new-wire-qualification
```

For these component receipts, `/absolute/Hepta` is a clean full checkout of
`e44c2b640af1dd02b7b45462ace6a0e8f85b9551`. The explicit cold compiler must have
SHA-256 `b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.
These identities are checked; they are not claims about a later paired release.
Use Python with the Hepta qualification dependencies and the original Rust 1.95.0
toolchain. All output directories must be new. The source checkout is read only;
`-I -B` prevents ambient Python imports and bytecode writes.

The author uses the existing HIA source authoring tools and the unchanged module
budgets. The qualification emits machine code through the explicit HIA-native
B3 compiler. It then builds the three unchanged original Rust functions with
Rust 1.95.0 and compares every native result with that independent executable.
The Rust harness supplies the original displayed `Context`/`bail` error boundary;
it does not implement snapshot-cache behavior. Complete original input files,
extracted functions, source, compiler, emitted machine code, cases and actual
results are bound in the qualification report. Original file Git identities are
checked before reference compilation.

The case set exhausts every typed `u16` limit and covers cursor prefixes,
all one-byte character values through valid UTF-8 strings, token/name boundaries,
decimal overflow, long leading zeroes and original error precedence. Separate
ABI controls check short buffers, malformed header words and preserved guards.
The compiler invocation and the native campaign retain separate evidence.

The wire reference is included completely under `wire_reference/`: its Rust
source, manifest and lockfile. Qualification builds it with `cargo +1.95.0 build
--locked --offline` in the output directory. It needs the pinned crates already
available in Cargo's local cache; on a connected build host they can be fetched
using the included manifest and `cargo +1.95.0 fetch --locked`. No oracle template
or executable is taken from a scratch directory. All 102 retained dependency
identities are checked against the original Runtime lock; the direct `serde`,
`serde_json` and `rmcp` features match the original manifest. The serializer itself
is the real SDK implementation, not a model of its expected output.

Both qualifiers use `custody.py` to check the actual Hepta support/source
contract at entry and exit, including all 2,009 manifest members in the recorded
e44 source observation. The support contract bytes must also match the pinned
Git object, and the source checkout must remain clean. Driver/helper bytes are
captured at entry and checked again before reporting success. This records
checked observations; it does not claim an atomic filesystem snapshot or a
security boundary against a process with the same operating-system UID.

### Observed native qualification

| Campaign | Original semantic comparisons | Additional ABI controls | Total native calls | Result |
| --- | ---: | ---: | ---: | --- |
| Cursor, with source custody | 67,471 | 135 refusal controls and 1 larger-output control | 67,607 | PASS |
| Exact SDK wire serializer | 1,090, including 16 over-budget results | 848 | 1,938 | PASS |

The wire cases cover every scalar U+0000–U+00FF, Unicode encoding boundaries,
adjacent escapes, deterministic mixed strings, representative page text and
exact 65,535/65,536/65,537-byte serialized boundaries for ASCII, every short
escape, other controls and multibyte text. Native reports bind the HIA source,
compiler, emitted machine code, original Rust inputs, oracle source/lock/binary,
actual cases and observations. Reports and binary artifacts stay in the explicit
qualification output directories rather than becoming source-tree substitutes.

## Integration boundary

These components supply typed cursor admission and outer MCP wire serialization.
The public dispatcher, snapshot lookup, original filesystem validation, pending
work ownership, lease renewal and inner page payload rendering retain their existing
owners. The current route-registration count is unchanged. The new component can
be composed after the existing typed parameter and host checks; successful cursor
ranges must be consumed while their input loan is alive. Whole-route acceptance
requires the real original stateful inventory and MCP tests after that composition.
Neither a source declaration nor these two local native comparisons establishes
whole-route replacement, worker installation or whole-runtime replacement.
