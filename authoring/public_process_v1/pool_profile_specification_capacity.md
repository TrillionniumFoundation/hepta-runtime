# Specification diagnostic capacity and disjoint workspace proof

This argument applies to the original 262144-byte JSON input domain and the
fixed HIA Serde/Rust 1.95 Debug helpers imported by the Specification author.
It does not grant executable qualification or qualify full Profile loading.

## Original counterexample

A root JSON string consisting of an opening quote, 262142 raw DEL bytes and a
closing quote is valid JSON with the original maximum input size. Rust Debug
renders each DEL byte as the six-byte sequence `\\u{7f}`. Deserializing that
string as Specification therefore needs 1572930 diagnostic bytes; its response,
including the unchanged 64-byte header, needs 1572994 bytes.

The old MESSAGE offset was 131072 and the old DATA offset was 1048576. The
diagnostic ended at 1704002, past the copied input and past the old maximum
workspace of 1572872 bytes. The old 1048576-byte output buffer was also too
small. A previous case using U+0080 had a smaller expansion per input byte and
did not cover this boundary. The original case remains in the fixture list.

## Complete string diagnostic bound

Let n be the complete input byte length, m the bytes inside the selected JSON
string's two quotes, and h = n - m - 2 the remaining input bytes. Thus
0 <= n <= L = 262144 and h >= 0. Escapes cannot make the Debug spelling longer
than six times their raw input byte extent: a raw one-byte DEL is the maximum
ratio; short escaped characters, Unicode escape sequences and multibyte UTF-8
have smaller or equal ratios. The two Debug quotes add two bytes.

The longest string type expectation is `, expected struct Specification`
(31 bytes). The prefix `invalid type: string ` is 21 bytes. The line suffix
has nine fixed bytes, at most h + 1 decimal line digits, eight fixed column
bytes and at most six decimal column digits. Valid JSON strings cannot contain
unescaped newlines, so every newline counted before the diagnostic lies among
the h remaining bytes. Consequently:

```text
D <= 21 + (2 + 6m) + 31 + 9 + (h + 1) + 8 + 6
   = 6n + 66 - 5h
   <= 6L + 66
   = 1572930.
```

This bound is attained by the maximum root DEL string: h = 0, line = 1,
column = 262144. Field expectations are shorter. Unknown-field errors copy
the decoded key bytes between their fixed delimiters, rather than applying
Rust Debug expansion, so their input-linear message and fixed eleven-field
suffix are below this bound. Duplicate/missing/sequence errors use fixed
field names and bounded counters. Syntax and EOF diagnostics use bounded
fixed strings plus the line/column suffix.

The imported number formatting path has a 128-byte numeric text region;
signed/unsigned integer text needs at most 21 bytes. Even its fixed type
prefix, expectation and position suffix stay below the string bound.
The actual imported float conversion helpers use at most 128 64-bit limbs
per region; their five limb bases are 0, 1040, 2080, 3120 and 4160. Their
formatting scratch begins at 6200, formatted bytes at 6144, and final results
at 7000/7008. Every such access is below offset 8192.

Successful responses need the 64-byte header, eleven 32-byte field records
and no more than n decoded payload bytes: at most 416 + L = 262560 bytes.
Decoding JSON escapes cannot expand beyond their raw JSON input extent.

## New layout

| Region | Half-open extent or maximum |
| --- | --- |
| Imported numeric scratch | [0, 8192) |
| Parser records | [16384, 16640) |
| Numeric display text | [24576, 24704) |
| Encoded Unicode Debug ranges | [32768, 36864) |
| Decoded Debug range table | Ends no later than 81920 |
| Eleven field records | [98304, 98656) |
| Complete diagnostic | [131072, 1704002) |
| Copied JSON input | Starts at DATA = 2097152 |
| Decoder output/sentinel | Covered by DATA + 2n + 8 |

MESSAGE is unchanged at 131072. DATA is now 2097152, so
MESSAGE + (6L + 66) = 1704002 < DATA. The exact admitted workspace is
DATA + 2n + 8 and its maximum is 2621448. Parser and decoding positions are
taken from their dynamic parser records; the imported number helpers receive
the current token bounds. No old hard-coded 1048576 input-region read is
part of this imported path.

The qualifier's default output buffer is 2097152 bytes, exceeding both the
maximum diagnostic response and successful response. This is a private
component layout adjustment. The public frame, original JSON limit, image
input/output capacities of 134217728, image workspace capacity of 268435456,
native compiler capacities and all construction deadlines are unchanged.

## Executable obligations

The original 861 fixtures must remain identical in bytes, names, groups and
order, including the random generator history. Append only the maximum root
DEL case and maximum boolean-field DEL case. The gate therefore has 863
original/native comparisons. It obtains expected values from the complete
original Rust Specification observer.

For the three existing capacity cases and both new diagnostic cases, check
output capacities 0, 63, exact minus one and exact, then workspace capacities
exact minus one and exact. The exact workspace call must simultaneously use
exact output capacity and verify the complete copied input. Ten original
malformed frame records still require unchanged output and workspace. These
are 40 control records, 45 control calls and 908 native calls in total.

Retain an isolated execution of the old image on the root DEL input as a
counterexample. Re-author and construct the new image with the complete
original 6056 cold compiler admission, then execute the unchanged original
comparisons and new controls. The proof above and static fixture comparison
are not substitutes for either executable result.
