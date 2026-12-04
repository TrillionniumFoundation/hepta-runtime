// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Qualification entry point. This executable has no model or effect authority.

use anyhow::{bail, Result};
use std::io::{Read, Write};

mod scalar_certificate;

fn main() -> Result<()> {
	let mut input = String::new();
	std::io::stdin()
		.take((scalar_certificate::MAX_ENVELOPE_BYTES + 1) as u64)
		.read_to_string(&mut input)?;
	if input.len() > scalar_certificate::MAX_ENVELOPE_BYTES {
		bail!("certificate envelope exceeds its byte allowance");
	}
	let result = scalar_certificate::verify_json(&input)?;
	std::io::stdout().write_all(result.as_bytes())?;
	std::io::stdout().write_all(b"\n")?;
	Ok(())
}
