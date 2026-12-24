# Selected search receipt timestamp wire guard

The original #598/#607 search reader stores `created_unix_ms:u128` but projects
it directly through `serde_json::json!` into `Value`. An unrepresentable u128 in
an actual selected row panics. Checking at original receipt-load time would
change behavior for unowned, revoked, cursor-excluded and beyond-page receipts.
This change checks only the original `brief` projection sites, using the actual
u64 JSON Value domain, and returns an explicit error without truncation or
integer wrap. Original record type and all owner, host, lock, RPC, durability and
filter ordering remain unchanged.

The post-effect observation helper requires separate handling because a start
or stop may already have had an effect. The original effect receipt bounded
fallback now also handles an unrepresentable timestamp: it retains the existing
search ID/host, original observed effect truth, durability result and
`automatic_retry:false`, and reports that timestamp details are unavailable.
It does not change the original valid wire-cap fallback, authorize a replay or
fabricate an effect outcome. Selected read-only projections fail closed. No
configuration or route selection change is included.

The independent Rust 1.95.0 oracle extracts exact original and candidate
`brief`, original effect observation/result functions, selected list body and
read projection expressions. Only original owned record and host-policy facts
are synthetic dependencies. Actual original and patched output comparison in
**each** of checked and unchecked arithmetic modes: 4,100 valid brief outputs,
1,002 valid effect responses (including original valid wire-cap fallback), 400
read projections, 320 complete selected list pages byte-identical. 80 original
panics on malformed selected/post-effect timestamps per mode are captured in
the disposable test: candidate gives 30 explicit selected read refusals and 50
bounded post-effect receipts retaining exact original effect-truth fields.
20 malformed foreign/revoked/cursor-excluded/beyond-limit list rows remain
unconsumed with byte-identical output. No actual owner/RPC/storage execution
or production qualification is claimed.

Two additional original crate tests are included; they are not represented as
having executed in the standalone oracle run. The isolated pinned Rust toolchain
does not have its rustfmt component, so no automatic format pass is claimed.
To reproduce the actual standalone comparison, save the exact #598
`src/mcp/runtime/search_jobs.rs` as `original.rs` and this draft's file as
`candidate.rs` beside `extract.py`; use `python3 -I -B extract.py` and compile the
exact emitted `oracle.rs` with Rust 1.95.0, original locked anyhow, serde_json
and rmcp dependency binaries, in both `-C overflow-checks=on` and
`-C overflow-checks=off`, then execute each. No actual private data is needed.
The existing actual native search-page experiment stays separate, not silently
requalified against this new source.
