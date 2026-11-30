// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Bounded one-shot public primitive diagnostic; no model or graph execution.

use std::io::{Read, Write};

use hepta_numpy_tanh_compat::{encode_response, evaluate_finite, parse_frame, MAX_INPUT_BYTES};

#[cfg(target_arch = "x86_64")]
fn mxcsr() -> u32 {
	let mut value = 0_u32;
	// This instruction reads the calling thread's mode without changing it.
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
compile_error!("This numeric-environment qualification requires x86_64");

fn run() -> Result<(), &'static str> {
	let mut raw = Vec::new();
	std::io::stdin()
		.take((MAX_INPUT_BYTES + 1) as u64)
		.read_to_end(&mut raw)
		.map_err(|_| "stdin read failed")?;
	let values = parse_frame(&raw)?;
	let before = mxcsr();
	if before & 0xe040 != 0 {
		return Err("RN and gradual underflow required");
	}
	let records = values
		.into_iter()
		.map(evaluate_finite)
		.collect::<Result<Vec<_>, _>>()?;
	let after = mxcsr();
	if after & 0xe040 != 0 {
		return Err("numeric mode changed");
	}
	let output = encode_response(&records, before, after);
	std::io::stdout()
		.write_all(&output)
		.map_err(|_| "stdout write failed")?;
	Ok(())
}

fn main() {
	if let Err(error) = run() {
		eprintln!("{error}");
		std::process::exit(2);
	}
}
