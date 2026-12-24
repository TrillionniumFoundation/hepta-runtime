# Private exact request-result read projection (598)

This additive experiment keeps the current owner and crypto boundary intact.
It ports neither the original retained result writer nor the ordinary MCP
router. No private real request data, credentials or production records are
read. All fixtures are generated synthetic bytes or deliberately malformed
post-lookup records.

Original Runtime #598 `67a406d008a331fa2981ed4a8bf5a75ee478a207`:
`src/mcp/runtime/request_results.rs` SHA-256
`1a61e64ffda7c1a374977ceb6e5cf08ad3062dc71bb826bd4ff89d590e2f432c`.
The reader is byte-identical at #591 `2d84281bc9b7a2502088af9a1cb6c424b96a69c3`
and #607 `b068edc066e9af7c584edd42a814b71c016dbe07`; the V9 async observation
and public owner-bound handler source also match #598 and #607. The independent
#607 request-audit change is not silently replaced. The pinned assembly Core
is `94929879cc198ea2be2e011944dfa471cdd30a37` (actual #598 product pair).

### Original boundary and exact refusal order

`server.rs` resolves verified private owner and invokes V9 `request_async`
observation **before** the requested reader, and annotates its response.
`request_status` additionally admits a narrowly scoped synthetic unknown only
when the first async observation explicitly lacks audit metadata and a second
actual optional audit read also confirms absence. Otherwise the original error
returns. Neither that race-sensitive status path nor the outer owner binding
is replaced here.

Inside original `request_result`, the typed page limit check precedes original
V8 audit lookup, current-config policy binding, and descriptor-bound retained
record lookup. Missing record, non-stored state, missing payload, canonical
base64 decode, length/full SHA-256 integrity, offset and page rendering have
the exact original precedence. Native components begin after the original
lookup dependency in this private fixture. The original owner/record checks,
crypto policy, durable admission, storage identities, V9 async observation,
and final response annotation are not executed or bypassed by this experiment.
Malformed records are fixture probes, not claims they could reach this point
from original disk validation.

### Native components

- `request_result_read_decode.hepta`: validates the entire UTF-8 byte span as
  canonical standard base64 (no nonterminal padding, invalid alphabet or
  nonzero unused tail bits), at most 87,384 encoded / 65,536 decoded bytes,
  then emits exact decoded bytes. The first output write occurs after complete
  validation and output capacity; invalid or short calls are atomic.
- `request_result_read_integrity.hepta`: phase 0 checks exact stored decoded
  length before requesting a full hash; phase 1 compares all 32 independently
  calculated hash bytes against the exact claimed 64-byte lowercase digest.
  Claim lengths and presence remain explicit; truncating a long claim cannot
  make it valid. Stock Core `sha256.hepta` computes the actual hash of the
  complete decoded bytes, not the page. The compare receives that hash from
  the existing admitted caller, never asserts authentication itself.
- `request_result_read_page.hepta`: canonical byte-for-byte original JSON with
  64 KiB retained maximum, 16 KiB independent byte page, exact default-normalized
  offset and limit, full digest, immutable snapshot and explicit `delivery_proven`
  and `automatic_retry` false. No replay or delivery claim is emitted. The
  private renderer admits only the original lowercase 64-byte request identity
  domain. The original outer SDK wire-size check remains mandatory.

Private borrowed spans are disjoint caller-owned synthetic fixtures. Decoder
workspace is exactly zero bytes. Integrity metadata is 96 bytes: mode, length
presence, hash presence, five reserved zero bytes, three LE u64 words (actual
length, claimed length, claimed hash byte length), 64 bounded claimed bytes.
Its destination is zero-sized. Page metadata is 102 bytes: exact request ID
64 ASCII bytes, full verified digest 32 binary bytes, LE u32 offset and LE u16
limit. It is read-only. Result codes belong to the experiment only: UINT32_MAX
semantic refusal, UINT32_MAX-1 short destination, UINT32_MAX-2 invalid framing,
UINT32_MAX-3 offset. Direct's separate outer ABI extent refusal carries
`0x100000000`; that distinction was directly observed on over-cap input in the
first run and retained. No compiler or cap changed when the observer was fixed.
Historical B2 is explicitly the separately pinned prior compiler image
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`, not current
cold, installation or production authority.

### Actual differential evidence

Original Rust 1.95.0 extraction retains exact original `base64`, `unbase64`,
`digest`, `page`, typed `limit` and post-lookup statements. Only the original
owner-bound record lookup is supplied as a synthetic `Option<Record>` fixture.
The actual original rmcp `CallToolResult` serialization checks the wire cap.

Both native Direct and historical B2 match **69,708** exact original decode rows
(66,963 accepted, 2,745 refused, 1,083 extra atomic short probes). All 256 one-byte
and 65,536 two-byte canonical payloads appear, along with invalid quartet and
UTF-8 input mutations and full 64 KiB retained extent. The Direct count includes
one outer ABI refusal; historical B2 executes the Core refusal for that case.

The separate **471** original post-lookup result rows include 383 full original
JSON success bytes and exact-fit/short observations, 400 actual native full
SHA-256 calculations, six length refusals prior to SHA, 12 digest refusals
prior to offset and five offset refusals only after integrity. The original
early fixture gates preserve limit/record/state/payload absence. All actual SDK
wire sizes are 533–22,393 bytes. Additional private frame/hash/ID mutations are
atomic. There are **73,956** actual calls per backend (147,912 combined), counting
all four images and the outer ABI observation. Nine independent Z3 source
counterexample obligations are UNSAT and two deliberate low-bit guard omission
mutants SAT; decimal and page extent finite domains were also enumerated. This
is not a universal full-machine refinement proof.

### Reproduce

Use separate clean #598 Runtime and #1410 Core source checkouts containing
both reviewed original Git objects (including #591); the experiment scripts
are in this draft. Generate identical source into a private output directory:

```sh
python3 -I -B oracle_extract.py --runtime /exact/runtime-598 --output oracle.rs
python3 -I -B generate.py --hepta /exact/core-949298 --output .
# Compile oracle.rs with original Rust 1.95.0 and locked original dependency
# binaries: anyhow, serde_json, rmcp, sha2. See dependency_pins.json.
# rustc --edition=2024 -C debuginfo=0 -L dependency=/exact/deps \
#   --extern anyhow=/exact/deps/libanyhow-...rlib \
#   --extern serde_json=/exact/deps/libserde_json-...rlib \
#   --extern rmcp=/exact/deps/librmcp-...rlib \
#   --extern sha2=/exact/deps/libsha2-...rlib oracle.rs -o oracle
python3 -I -B qualify.py --hepta /exact/core-949298 --oracle ./oracle \
  --seed /exact/private/prior-B2.image.bin --area /new/private/evidence
python3 -I -B prove.py --solver /pinned/z3-python-package-root --output proof-summary.json
```

The summary reports exact original/source/machine/corpus identities without
publishing raw host paths or real private data. No public route registration,
actual owner authentication, physical state provenance, transport delivery,
installation, complete runtime rewrite or production activation is claimed.
