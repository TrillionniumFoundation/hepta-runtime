// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! One bounded stdin frame; the external owner must account and reap the process.
use hepta_renewal_sigmoid_trace::{handle, INPUT_CAP};
use std::io::{Read, Result, Write};

fn main() -> Result<()> {
	let mut input = Vec::new();
	std::io::stdin()
		.lock()
		.take((INPUT_CAP + 1) as u64)
		.read_to_end(&mut input)?;
	let output = handle(&input)?;
	std::io::stdout().lock().write_all(&output)
}
