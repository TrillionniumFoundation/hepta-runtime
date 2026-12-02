// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded native runner for the identical public Runtime preflight module.

#[path = "../../../src/mcp/weight_span.rs"]
mod weight_span;

use anyhow::{ensure, Context, Result};
use std::io::{Read, Write};

fn main() -> Result<()> {
	let mut raw = Vec::new();
	std::io::stdin()
		.take(2 * 1024 * 1024 + 1)
		.read_to_end(&mut raw)?;
	ensure!(
		raw.len() <= 2 * 1024 * 1024,
		"preflight request exceeds 2 MiB"
	);
	let arguments: Vec<_> = std::env::args().skip(1).collect();
	let result = match arguments.as_slice() {
		[] => {
			weight_span::evaluate(serde_json::from_slice(&raw).context("exact span request JSON")?)?
		}
		[mode] if mode == "--represented-candidate" => weight_span::candidate::evaluate(
			serde_json::from_slice(&raw).context("represented span request JSON")?,
		)?,
		_ => anyhow::bail!("expected no arguments or --represented-candidate"),
	};
	let mut out = std::io::stdout().lock();
	serde_json::to_writer(&mut out, &result)?;
	out.write_all(b"\n")?;
	Ok(())
}
