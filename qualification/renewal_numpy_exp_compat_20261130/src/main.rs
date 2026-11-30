// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded standalone logit-only primitive; no model or filesystem reads.

use hepta_numpy_exp_compat::{encode_response, evaluate_logit, parse_frame, MAX_INPUT_BYTES};
use std::io::{Read, Write};

#[cfg(target_arch = "x86_64")]
fn mxcsr() -> u32 {
	let mut value = 0_u32;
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
compile_error!("This floating-environment qualification requires x86_64");

fn run() -> Result<(), &'static str> {
	let mut input = Vec::new();
	std::io::stdin()
		.take((MAX_INPUT_BYTES + 1) as u64)
		.read_to_end(&mut input)
		.map_err(|_| "stdin read")?;
	let values = parse_frame(&input)?;
	let before = mxcsr();
	if before & 0xe040 != 0 {
		return Err("RN and gradual underflow required");
	}
	let records = values
		.into_iter()
		.map(evaluate_logit)
		.collect::<Result<Vec<_>, _>>()?;
	let after = mxcsr();
	if after & 0xe040 != 0 {
		return Err("floating mode changed");
	}
	std::io::stdout()
		.write_all(&encode_response(&records, before, after))
		.map_err(|_| "stdout write")?;
	Ok(())
}

fn main() {
	if let Err(error) = run() {
		eprintln!("{error}");
		std::process::exit(2);
	}
}
