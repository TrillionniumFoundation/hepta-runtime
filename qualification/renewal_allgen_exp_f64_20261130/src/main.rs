// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded supplied-state diagnostic. No filesystem, model writes, or network.

use anyhow::{ensure, Context, Result};
use hepta_renewal_allgen_exp_f64::batch::{
	evaluate, BatchParams, MAX_INPUT_BYTES, MAX_OUTPUT_BYTES,
};
use std::io::{Read, Write};

#[cfg(target_arch = "x86_64")]
fn mxcsr() -> u32 {
	let mut value = 0_u32;
	// Observe the thread mode without changing it.
	unsafe {
		std::arch::asm!(
			"stmxcsr [{ptr}]",
			ptr = in(reg) &mut value,
			options(nostack, preserves_flags)
		);
	}
	value
}

#[cfg(not(target_arch = "x86_64"))]
compile_error!("The frozen numeric admission requires x86_64");

fn run() -> Result<()> {
	let mut raw = Vec::new();
	std::io::stdin()
		.take((MAX_INPUT_BYTES + 1) as u64)
		.read_to_end(&mut raw)
		.context("stdin read")?;
	ensure!(raw.len() <= MAX_INPUT_BYTES, "input byte cap");
	let params: BatchParams = serde_json::from_slice(&raw).context("batch request schema")?;
	let mut result = evaluate(&params, mxcsr())?;
	result.mxcsr_after = mxcsr();
	ensure!(result.mxcsr_after & 0xe040 == 0, "numeric mode changed");
	let encoded = serde_json::to_vec(&result)?;
	ensure!(encoded.len() <= MAX_OUTPUT_BYTES, "output byte cap");
	std::io::stdout()
		.write_all(&encoded)
		.context("stdout write")?;
	Ok(())
}

fn main() {
	if let Err(error) = run() {
		eprintln!("{error:#}");
		std::process::exit(2);
	}
}
