# Private search-list and search-result page budget projection (598)

Runtime #598 `67a406d008a331fa2981ed4a8bf5a75ee478a207` and #607
`b068edc066e9af7c584edd42a814b71c016dbe07` contain the identical original
`src/mcp/runtime/search_jobs.rs` (SHA-256
`d24a8e03a636cc0ed570fed36ea4d4505c285ddc3e963053c2496f683c127537`). The exact
Core assembler is the #598/#607 source pair
`94929879cc198ea2be2e011944dfa471cdd30a37`. The historical B2 compiler proof is
explicitly a prior image, not new cold or installed qualification. This is a
separate additive experiment; no production dispatch, caller binding, policy,
remote search, private receipt, or state owner is modified or invoked.

### Original read boundaries

The original server resolves private owner first. `search_list` validates that
owner and page limit, validates optional cursor grammar, obtains sorted original
retained receipt records, and reconciles actual active state. Its filter is
in the original order: matching owner, current pinned host/read-root policy,
then lexicographic `id > after_id`. Unowned/revoked data is never passed into
this native cursor experiment. Reconciliation can update durable observation;
we do not imply the whole list handler is effect-free.

The original list builds each `brief` lazily from the already authorized prefix,
up to the requested 1–32 rows. A single first row is always taken even if its
trial wire is oversized; later rows are popped if the trial `{"searches":...}`
SDK wire exceeds `96 KiB - 1024`. The original final response independently
checks the `96 KiB` SDK wire cap. `next_after_id` is exactly the last selected
owned ID only when more authorized rows remain. The cursor need not name an
existing record and never advances other callers' cursors.

`search_results` has original owner, record lock, durable receipt, pinned host
and RPC dependencies, cursor 0–1000 and limit 1–32. Interrupted results have
a separate original unavailable snapshot response. Other result trials consume
the exact original canonical `{"search":brief,"snapshot":native}` JSON. The
wire may demand another read of the same cursor at floor(limit/2), minimum one.
Limit one is accepted even if oversized at this intermediate gate. Original
state validation, durable record update and final response cap occur only after
choosing the accepted native result. The private budget component never executes
or repeats a remote request and cannot authorize a retry, effect or publication.
Original scope annotation independently enforces the 64 KiB annotated response
limit; this experiment observes the earlier `search_jobs` 96 KiB cap only.

### Private spans and exact budget

The exact original locked `CallToolResult::success(ContentBlock::text(""))`
serialization is **79 bytes**. For a canonical original JSON text span, it has
no raw ASCII control bytes and its outer JSON string doubles only raw quote and
backslash bytes. The actual native budget is therefore 79 + UTF-8 byte length +
quote/backslash count. This is tested against original Rust serialization with
Unicode, control escape sequences and exact threshold boundaries. The native
component **requires original canonical serialization**; it does not replace a
JSON parser, typed `brief`, owner admission, or remote result authentication.

- `search_list_cursor.hepta`: read span is the optional original opaque cursor
  (absent uses empty span), private metadata mode and presence bytes, plus
  already owner/policy-admitted candidate ID for comparison mode. The exact
  lowercase 64-hex grammar and strict bytewise greater-than are enforced.
- `search_page_budget.hepta`: mode 0 consumes precisely the next originally
  admitted canonical brief row; metadata tracks accepted count, requested limit,
  prior selected row/comma bytes and outer escape count. It returns exact trial
  wire size, accept/drop and updated counters; drop preserves old counters.
  Mode 1 receives the complete original serialized result trial and returns its
  exact wire size and accept/smaller-limit choice. It does not inspect or accept
  native search state. Metadata is 16 bytes; result is 16 bytes: accept, limit,
  count, reserved zero, LE u32 trial wire size, selected raw bytes and escape
  count. Each row is offered lazily, not pre-serialized for unauthorized or
  unconsumed receipts.
- `search_list_render.hepta`: only the selected, originally serialized canonical
  row fragments, comma-joined without brackets, and exact original selected
  count, normalized limit, total authorized row count, accepted raw/escape
  counts, last selected ID. The 88-byte private metadata carries count/limit,
  six reserved zeros, LE u64 owned count, two LE u32 byte/escape counts, 64-byte
  last ID (zero when empty). The last ID is the corresponding already admitted
  original row ID; the native renderer does not infer record identity from
  arbitrary JSON. It checks consistency, raw control-byte refusal, exact final
  wire cap, then emits byte-for-byte original sorted JSON. Destination remains
  untouched on all refusal paths. Private codes UINT32_MAX semantic invalid,
  -1 short, -2 framing, -3 final wire cap relative to UINT32_MAX.

### Actual differential

Pinned Rust 1.95.0 oracle extracts the original `valid_id`, original owner and
page-limit guards, exact owner/policy/cursor filter, actual original `brief`,
original list loop/next cursor and response cap. Only original host-policy
fact and source gathering are supplied by synthetic fixtures. Result trial
uses the exact original budget predicate and limit-halving statement.

**7,694 original list rows and 252 original result budget rows per backend**.
Actual HIA Direct and historical B2 run 11,671 calls each, 23,342 combined.
Each backend: 1,541 admitted ID comparisons, 631 lazy list trials including
8 drops; 511 full list JSON outputs exact and extra capacity, 511 short atomic
refusals, 7,175 malformed cursor refusals, two final-wire refusals; 248 result
trials including 119 accepts/129 halves. Original upstream owner/limit and
result limit/cursor refusals are compared separately without simulating owner
admission. Actual final wire spans 158–100,000 bytes, including exact 96 KiB
boundary and deliberate synthetic oversized first-row controls (not valid
persisted receipts). Trial span 315–127,403 bytes. All additional malformed
private frame and capacity tests preserve input, scratch and output canaries.
Five independent source arithmetic/selection obligations are UNSAT with two
SAT omission mutants. Not a parser or all-machine proof.

### Reproduce

Use separately clean #598 Runtime and #1410 Core checkouts, both Runtime Git
objects #598/#607, and the pinned historical B2 image
`b795b6c7113388d6beb58e0e545164ad1cd03cc30ab07a7786b740efe4b9df96`.

```sh
python3 -I -B oracle_extract.py --runtime /exact/runtime-598 --output oracle.rs
python3 -I -B generate.py --hepta /exact/core-949298 --output .
# rustc 1.95.0, edition 2024, original locked anyhow/serde_json/rmcp; see dependency_pins.json
# Build oracle.rs and optionally wire_probe.rs against those binaries.
python3 -I -B qualify.py --hepta /exact/core-949298 --oracle ./oracle \
  --seed /exact/private/prior-B2.image.bin --area /new/private/evidence
python3 -I -B prove.py --solver /pinned/z3-python-package-root --output proof-summary.json
```

No actual owned search record, host binding, external search, durable cursor,
state refresh, worker snapshot or receipt publication is executed. Current
native source registration and ordinary production handlers stay unchanged.
