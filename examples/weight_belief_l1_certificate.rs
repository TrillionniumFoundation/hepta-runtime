// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Standalone bounded stdin/stdout research driver. No MCP or artifact owner.

use anyhow::{bail, Result};
use std::io::{Read, Write};

use hepta_runtime::mcp::weight_belief_l1_certificate;

fn run() -> Result<()> {
	let mut arguments = std::env::args().skip(1);
	if arguments.next().as_deref() != Some("--expected-request-sha256") {
		bail!("usage: hepta-belief-l1-gap --expected-request-sha256 LOWERCASE_SHA256");
	}
	let expected = arguments
		.next()
		.ok_or_else(|| anyhow::anyhow!("missing expected request SHA-256"))?;
	if arguments.next().is_some() {
		bail!("unexpected extra argument");
	}
	let limit = weight_belief_l1_certificate::MAX_INPUT_BYTES;
	let mut raw = Vec::new();
	// The external qualification supervisor also bounds blocking stdin time.
	std::io::stdin()
		.lock()
		.take((limit + 1) as u64)
		.read_to_end(&mut raw)?;
	let result = weight_belief_l1_certificate::verify(&raw, &expected)?;
	let output = serde_json::to_vec(&result)?;
	if output.len() + 1 > weight_belief_l1_certificate::MAX_OUTPUT_BYTES {
		bail!("certificate output byte limit exceeded");
	}
	let mut stdout = std::io::stdout().lock();
	stdout.write_all(&output)?;
	stdout.write_all(b"\n")?;
	stdout.flush()?;
	Ok(())
}

fn main() {
	if let Err(error) = run() {
		// Error messages contain only fixed labels or bounded row indices.
		eprintln!("BELIEF_L1_CERTIFICATE_REJECTED: {error}");
		std::process::exit(2);
	}
}
