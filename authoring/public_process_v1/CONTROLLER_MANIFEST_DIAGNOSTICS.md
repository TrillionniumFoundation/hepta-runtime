# Typed controller Manifest diagnostics

The private native HIA owner in
`staged/public_process_controller_manifest_error_v1.hepta`
implements the exact error text, category and byte position of the original
`serde_json::from_slice::<Manifest>` in
`src/mcp/hia_controller_release.rs`. It uses the locked production
Serde derive and serde_json features `float_roundtrip` and `raw_value`
as its differential reference.

The original typed arena parser still owns successful manifest decoding.
This diagnostic owner accepts exactly the same typed grammar: an object with
required `schema: String` and `files: BTreeMap<String, String>`,
or the derive's two-element sequence form. It rejects duplicate struct
fields, preserves map duplicate semantics, and rejects unknown struct
fields before visiting their values. A successful result does not admit a
controller schema version, role inventory, pin, file or installed release.

The native implementation imports the existing HIA JSON lexer, integer and
float handling, UTF-8 checks, syntax diagnostics and number formatting with
an inverse AST equality proof. The new grammar follows the typed derive's
error precedence, including its closing-container consumption before
positioning unknown-field, duplicate-field and sequence-length errors.
The string Debug table contains 905 ranges from Rust 1.95's actual string
formatter. Its 1,111,936 non-ASCII Unicode scalar checks are repeated by the
Rust qualification executable; 128 ASCII scalars are covered separately in
the native differential corpus. The table is compressed to 1,896 bytes by
the author and decoded by HIA. No Rust, Python, JSON parser or Unicode
callback runs inside the native owner.

## Private ABI

The entry is `f0(readbuf input, mutbuf output, mutbuf workspace) -> u32`.
Words are little-endian u64.

| Input offset | Value |
| --- | --- |
| 0 | Eight bytes `HCMDEQ01` |
| 8 | Operation 1 |
| 16 | Raw manifest byte count, 0 through 16,384 |
| 24 | Exactly that many unvalidated bytes |

The required workspace is `1,048,576 + 2 * raw_byte_count + 8`
bytes. The result starts with a 64-byte header:

| Output offset | Value |
| --- | --- |
| 0 | Eight bytes `HCMDEP01` |
| 8 | 0 for typed success, 1 for a diagnostic |
| 16 | 0 on success; 1 Syntax, 2 Eof, 3 Data |
| 24 | Original one-based line, or zero on success |
| 32 | Original byte column, or zero on success |
| 40 | Diagnostic UTF-8 byte count, or zero on success |
| 48, 56 | Reserved zero |
| 64 | Exact Error::Display bytes, including its line/column suffix |

Typed success returns exactly 64 bytes. Failure returns 64 plus the
diagnostic byte count; the text can contain decoded control bytes from an
unknown field, as the original display does. It has no trailing NUL.

`0xffffffff` rejects a malformed private request.
`0xfffffffe` reports actual output/workspace shortage.
Both preserve every output byte, including when output is shorter than the
header. Workspace is private scratch and is reinitialized for each call.

The startup owner invokes this diagnostic at phase 8 after its pinned
manifest file has passed the original custody, extent and identity checks
and the typed arena parser rejects it. Its stage-6 reply returns the exact
diagnostic after the 80-byte startup header, with its length at offset 64.
Capacity retry reuses the completed child and the same captured bytes.
This owner does not authorize rereading a pathname or substituting a new
manifest after the identity check. Native diagnostic failure cannot choose
a legacy parser.

## Regeneration and qualification

Use the declared clean compiler checkout at commit
`6056b159a3a9201017976f9f2d6b37910c72ac51` and its full cold receipt:

```sh
python3 -B authoring/public_process_v1/author_controller_manifest_error.py \
  --runtime "$RUNTIME" --hepta "$HEPTA" \
  --output "$RUNTIME/authoring/public_process_v1/staged"

python3 -B tests/hia_native/public_process_observation/qualify_controller_manifest_error.py \
  --runtime "$RUNTIME" --hepta "$HEPTA" --cold "$COLD" \
  --output "$FRESH_OUTPUT"
```

The qualification freshly compiles both the new diagnostic owner and the
unchanged typed arena parser after complete compiler source, cold phase
archive and journal admission. It builds the exact original Manifest derive
using Rust 1.95 and the repository's locked dependency identities and
configured features. The corpus compares complete display bytes, category,
line and byte column, and cross-checks the original typed parser's acceptance
for every row. It includes malformed UTF-8, escapes, floating-point limits,
duplicate fields, map duplicates, Unicode Debug range boundaries, byte
mutations, exact manifest extent, and depths 127/128/129. The shallow typed
grammar rejects these deep values at the first unexpected type or field;
a generic whole-Value preflight would produce the wrong diagnostic.

Guard-page tests cover exact output/workspace capacity and one byte less,
zero/short output, malformed frames, over-limit raw input, and unchanged
output on all refusals. Regeneration into a second directory must reproduce
the complete HIA source and composition bytes.

The diagnostic result and proof are private component evidence. This change
does not register process_read/process_status, change the installed source
contract or establish whole-runtime completion.
