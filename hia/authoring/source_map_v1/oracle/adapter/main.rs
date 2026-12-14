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
            Ok(input) => mcp::rea_source_map::oracle_entry(&input),
            Err(error) => serde_json::json!({"ok":false,"error":error.to_string()}),
        };
        serde_json::to_writer(&mut stdout,&value)?;
        stdout.write_all(b"\n")?;
        stdout.flush()?;
    }
    Ok(())
}
