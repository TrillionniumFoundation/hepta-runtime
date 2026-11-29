// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded stdin/stdout driver for independent finite-law qualification only.

use anyhow::Result;
use hepta_runtime::mcp::weight_conditional_compile::{evaluate_bytes, MAX_INPUT_BYTES};
use std::io::{Read, Write};

fn main() -> Result<()> {
	let mut raw = Vec::new();
	std::io::stdin()
		.lock()
		.take((MAX_INPUT_BYTES + 1) as u64)
		.read_to_end(&mut raw)?;
	let encoded = evaluate_bytes(&raw)?;
	let mut output = std::io::stdout().lock();
	output.write_all(&encoded)?;
	output.write_all(b"\n")?;
	output.flush()?;
	Ok(())
}
