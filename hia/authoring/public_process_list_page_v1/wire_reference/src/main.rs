// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original RMCP text-result serialization reference for the native page gate.
use std::io::{self, BufRead, BufWriter, Write};
fn main() {
    let mut output = BufWriter::new(io::stdout().lock());
    for line in io::stdin().lock().lines() {
        let text: String = serde_json::from_str(&line.unwrap()).unwrap();
        let wire = rmcp::model::CallToolResult::success(vec![rmcp::model::ContentBlock::text(text)]);
        let bytes = serde_json::to_vec(&wire).unwrap();
        for byte in bytes {
            write!(output, "{byte:02x}").unwrap();
        }
        writeln!(output).unwrap();
    }
}
