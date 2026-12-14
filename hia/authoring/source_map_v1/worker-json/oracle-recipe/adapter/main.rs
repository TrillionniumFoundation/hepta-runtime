// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// Apache-2.0. Isolated original-parser JSONL observation harness.
mod mcp;
use std::io::{BufRead, Write};
fn main() -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        let value = match serde_json::from_str::<serde_json::Value>(&line) {
            Ok(input) => worker_json_oracle_entry(&input),
            Err(error) => serde_json::json!({"ok":false,"error":error.to_string()}),
        };
        serde_json::to_writer(&mut stdout,&value)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    }
    Ok(())
}


fn worker_json_oracle_entry(input: &serde_json::Value) -> serde_json::Value {
    if input.get("op").and_then(serde_json::Value::as_str) != Some("worker_request") {
        return mcp::rea_source_map::oracle_entry(input);
    }
    if let Some(wire) = input.get("wire").and_then(serde_json::Value::as_str) {
        return mcp::rea_source_map::oracle_worker_request_bytes(wire.as_bytes());
    }
    if let Some(value) = input.get("bytes") {
        return match serde_json::from_value::<Vec<u8>>(value.clone()) {
            Ok(bytes) => mcp::rea_source_map::oracle_worker_request_bytes(&bytes),
            Err(error) => serde_json::json!({"adapter_error": error.to_string()}),
        };
    }
    serde_json::json!({"adapter_error": "raw wire or byte array is required"})
}
