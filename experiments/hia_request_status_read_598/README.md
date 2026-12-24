# Private exact V8/V9 request-status read projection (598)

This is separate from `operation_status`, the request-result reader and the
retention writer. It consumes only already admitted original typed status
facts. The ordinary credential/native-session owner binding, actual audit
reads, V9 async identity/policy binding, descriptor-bound result lookup, and
scope response annotation remain original. No actual private records or
owner scope are read or simulated as production success.

Reviewed Runtime #598 `67a406d008a331fa2981ed4a8bf5a75ee478a207` and #607
`b068edc066e9af7c584edd42a814b71c016dbe07` have identical original
`request_results.rs`, `request_async.rs`, and `server.rs` bytes, checked by
`oracle_extract.py`. The later #607 request-audit change is not replaced or
relabeled. The pinned Hepta assembler is #1410
`94929879cc198ea2be2e011944dfa471cdd30a37`. The separately pinned historical B2
compiler image is not the current cold/production or installed owner.

### Exact original semantics

The original server resolves the owner first, runs V9 async observation, and
calls the original base request status reader. The normal base response uses
its actual audit dispatch state, optional full unsigned 64-bit elapsed time,
the exact retained-result state mapping, and optional retained byte length.
Only the three original DTO tools (`host_list`, `host_health`, `effective_config`)
can have retained records. Missing results are distinguished as policy-not-
retained or legacy/unavailable based on the exact original eligible set.

When V9 observation is available, the original code prefers non-unknown live
phase (queued/running/settling) over durable terminal state and merges the
complete original observation object into base status. The durable result is
not treated as proof of delivery, retry, remote effect termination or restart
execution. The original async/audit observation may fail; the native renderer
never suppresses such a real error.

The exceptional unknown fallback is admissible only after the original
reader actually errors, the first original async observation explicitly says
`audit_metadata_available=false`, **and the second real optional audit read
also reports absence**. Any present/unsafe/corrupt/foreign record or audit
read error obeys original refusal; no native execution can infer the two facts.
The private fallback renderer merely requires those facts already admitted by
its caller, and emits the exact original unknown/unavailable/inner-receipt-
false response and V9 merge. Its output cannot be used to bypass the original
reads or authorize a fallback. The final original credential/session scope
annotation and production SDK wire gate remain outside this component.

### Private frame and bounds

A disjoint caller-owned read span (96–160 bytes), writable output, empty
workspace. Bytes 0–8: normal/fallback mode, async observation presence, live
ordinal, optional durable ordinal, audited metadata presence, independently
verified second-audit-absence mark, original dispatch state, result record
state, elapsed presence. Bytes 9–15 must be zero. Bytes 16–23 and 24–31 are
little-endian u64 elapsed and payload bytes; absent values are canonical zero.
Bytes 32–95 are the exact original lowercase hex request ID; normal mode also
carries original 1–64-byte lowercase/underscore tool name. A retained result
requires eligible tool and payload length at most 65,536. Only a stored record
can have a nonzero payload length. Fallback has no tool, elapsed or payload,
requires both absent audit facts explicitly, and refuses all contradictory
frames. Normal mode never carries a second-audit-absence fact. All validation
and exact output extent occur before any output write. Private status codes:
UINT32_MAX semantic frame refusal; UINT32_MAX−1 short; UINT32_MAX−2 framing.
These codes are not a production API or original owner rejection replacement.

Original elapsed may be any u64. Native decimal uses exact unsigned long
division with bounded remainder; no overflow-prone reciprocal multiply over
this wide domain. Independent integer source lemmas verify the Euclidean step
and no-wrap bounds; omission mutants remain satisfiable. No claim of complete
machine/pointer/authority proof is made.

### Real evidence

The exact original Rust oracle extracts unchanged `eligible`, `result_state`,
`page`, base status JSON, V9 snapshot choice and original merge/fallback bodies.
Only the already admitted original typed facts substitute for the original
owner/async/audit/record dependencies. The original rmcp SDK wrapper wire size
is observed; post-scope annotation and actual transport are not executed.

**2,072** original rows per backend: 1,344 base, 704 V9 joins, 24 already
admitted double-absence fallback projections. Original JSON bytes match
actual Direct and historical B2 images exactly at exact-fit and larger output
capacity. Original SDK wire sizes 502–790 bytes. Per backend: 2,072 one-byte
short atomic probes; all 15,360 invalid ID-byte positions, all 14,656 invalid
tool-byte positions, 32 enum/reserved, 16 contradictory-fact and five framing
controls. **36,285** native calls/backend; 72,570 combined. Full u64 boundary
and seeded random elapsed values, absent/zero distinct, all stored states,
all live/durable combinations and explicit no-delivery fields are represented.
Five independently checked bounded source obligations have UNSAT counterexamples;
two deliberate guard omission mutants have SAT witnesses.

Two actual historical-B2 compilation attempts refused with the original
`args` error 15 (more than 16 continuation arguments; original source
`generate_hia_selfhost.py`). Literal reuse alone did not fix the early parser
refusal. The final author splits validator functions to reduce continuation
live arguments without dropping validation or raising compiler limits. Final
50 functions/303 blocks/5,076 ops compile and execute actual B2. The three
original sanitized compile receipts are retained, including the refusals. The
old generated sources remain separately captured with their exact receipt
hashes; neither unsuccessful source is counted as native qualification.

### Reproduce

Supply clean exact Runtime #598 plus the #607 immutable object checked by the
extractor, exact Core #1410, actual pinned historical B2 and locked original
Rust libraries. From this experiment directory:

```sh
python3 -I -B oracle_extract.py --runtime /exact/runtime-598 --output oracle.rs
python3 -I -B generate.py --hepta /exact/core-949298 --output request_status_read_projection.hepta
# rustc 1.95.0, original anyhow/serde_json/rmcp dependencies as in dependency_pins.json
# rustc --edition=2024 -C debuginfo=0 -L dependency=/exact/deps \
#   --extern anyhow=/exact/deps/libanyhow-...rlib \
#   --extern serde_json=/exact/deps/libserde_json-...rlib \
#   --extern rmcp=/exact/deps/librmcp-...rlib oracle.rs -o oracle
python3 -I -B qualify.py --hepta /exact/core-949298 --oracle ./oracle \
  --seed /exact/private/prior-B2.image.bin --area /new/private/evidence
python3 -I -B prove.py --solver /pinned/z3-python-package-root --output proof-summary.json
```

This does not establish original owner binding, actual double audit observation,
record/FD identity, native state ownership, durable effects, source registration,
public service or installed/production qualification. It cannot claim delivery,
restart execution or old-stack removal.
