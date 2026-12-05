# Original Rust parameter oracle

This standalone executable preserves the `HostProcessesParams` field order,
types, defaults, and `deny_unknown_fields` attribute from
`src/mcp/runtime/operator.rs`. It uses the Runtime's exact serde and serde_json
versions and serde_json features. The unrelated `schemars::JsonSchema` derive
is the sole omitted derive. `source.json` binds the original source and the
preserved struct; `original-struct.rs.txt` retains its exact original bytes.

Each standard-input line is raw JSON. The executable first parses
`serde_json::Value`, writes that value's compact canonical JSON, and then calls
`serde_json::from_value::<HostProcessesParams>`. It reports the unmodified serde
error string or the exact host, defaulted `after_pid`, and defaulted/clamped
`limit` used by the original controller. Duplicate keys therefore collapse in
the Value parser before parameter deserialization. Escaped keys are decoded
before the canonical object is sorted.

The public HIA projection's input contract is a canonical JSON **map** from MCP
arguments. The corpus labels JSON arrays/scalars and invalid JSON separately;
observing the original serde behavior on them does not expand that contract.
In particular, derived serde structs can accept positional JSON arrays, which
is not claimed as public map-projection behavior. This oracle does not resolve
host configuration or perform any process operation.

Build with Rust 1.95.0 on ROG using the existing Cargo cache:

```sh
cargo +1.95.0 build --offline --locked --manifest-path oracle/Cargo.toml
```

Run the resulting `hia-host-processes-params-oracle` with JSONL on standard
input. `--metadata` prints the source identity. The adjacent `cases.json`
preserves each raw input spelling and stores exact observations from the Rust
executable after qualification; Python is only used for transport and corpus
packaging, never as a substitute deserializer or error oracle.
