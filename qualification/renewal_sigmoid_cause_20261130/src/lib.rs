// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Bounded terminal arithmetic trace. This does not execute a model or grant authority.

use std::io::{Error, ErrorKind, Read, Result};

pub const MAX_WORDS: usize = 4096;
pub const INPUT_CAP: usize = 12 + MAX_WORDS * 16;
pub const MAPS_CAP: usize = 65536;
pub const HEADER_BYTES: usize = 28;
pub const TRACE_WORDS: usize = 17;
pub const INPUT_MAGIC: [u8; 8] = *b"HEXPSI01";
pub const OUTPUT_MAGIC: [u8; 8] = *b"HEXPSO01";

fn rejected(message: &'static str) -> Error {
	Error::new(ErrorKind::InvalidData, message)
}

#[cfg(target_arch = "x86_64")]
fn observe_mode() -> Result<u32> {
	let mut value = 0_u32;
	// SAFETY: STMXCSR writes four bytes to this live aligned u32 and changes no mode.
	unsafe {
		std::arch::asm!(
			"stmxcsr [{pointer}]",
			pointer = in(reg) &mut value,
			options(nostack, preserves_flags)
		);
	}
	if value & 0xe040 != 0 {
		return Err(rejected("RN and gradual underflow required"));
	}
	Ok(value)
}

#[cfg(not(target_arch = "x86_64"))]
fn observe_mode() -> Result<u32> {
	Err(rejected("x86_64 observation required"))
}

/// raw, clipped, negated, exp, denominator, belief, call product, call,
/// put product, put, supplied exp and its six downstream intermediates.
/// Supplied words are only a diagnostic intervention, never source authority.
pub fn trace(raw: f64, supplied_exp: f64) -> Result<[f64; TRACE_WORDS]> {
	if !raw.is_finite() || !supplied_exp.is_finite() || supplied_exp <= 0. {
		return Err(rejected("finite original logit required"));
	}
	let clipped = raw.clamp(-700., 700.);
	let negative = -clipped;
	let exponential = negative.exp();
	let denominator = 1. + exponential;
	let belief = 1. / denominator;
	let call_product = 2. * belief;
	let call = 1. - call_product;
	let put_product = 2. * belief;
	let put = put_product - 1.;
	let supplied_denominator = 1. + supplied_exp;
	let supplied_belief = 1. / supplied_denominator;
	let supplied_call_product = 2. * supplied_belief;
	let supplied_call = 1. - supplied_call_product;
	let supplied_put_product = 2. * supplied_belief;
	let supplied_put = supplied_put_product - 1.;
	Ok([
		raw,
		clipped,
		negative,
		exponential,
		denominator,
		belief,
		call_product,
		call,
		put_product,
		put,
		supplied_exp,
		supplied_denominator,
		supplied_belief,
		supplied_call_product,
		supplied_call,
		supplied_put_product,
		supplied_put,
	])
}

fn mappings() -> Result<Vec<u8>> {
	let mut bytes = Vec::new();
	std::fs::File::open("/proc/self/maps")?
		.take((MAPS_CAP + 1) as u64)
		.read_to_end(&mut bytes)?;
	if bytes.len() > MAPS_CAP {
		return Err(rejected("loaded mapping inventory cap"));
	}
	Ok(bytes)
}

/// Validate the whole request before the first exponential. No paths or model data schema.
pub fn handle(input: &[u8]) -> Result<Vec<u8>> {
	if input.len() < 12 || input.len() > INPUT_CAP || input[..8] != INPUT_MAGIC {
		return Err(rejected("bounded complete input frame"));
	}
	let count = u32::from_le_bytes(input[8..12].try_into().map_err(|_| rejected("count"))?)
		as usize;
	if count == 0 || count > MAX_WORDS || input.len() != 12 + 16 * count {
		return Err(rejected("exact nonempty input extent"));
	}
	let mut values = Vec::with_capacity(count);
	for bytes in input[12..].chunks_exact(16) {
		let raw = f64::from_le_bytes(bytes[..8].try_into().map_err(|_| rejected("word"))?);
		let supplied_exp = f64::from_le_bytes(
			bytes[8..].try_into().map_err(|_| rejected("exp word"))?,
		);
		if !raw.is_finite() || !supplied_exp.is_finite() || supplied_exp <= 0. {
			return Err(rejected("complete finite input required before any exp"));
		}
		values.push((raw, supplied_exp));
	}
	let maps_before = mappings()?;
	let before = observe_mode()?;
	let mut payload = Vec::with_capacity(count * TRACE_WORDS * 8);
	for (value, supplied_exp) in values {
		for word in trace(value, supplied_exp)? {
			payload.extend_from_slice(&word.to_le_bytes());
		}
	}
	let after = observe_mode()?;
	let maps_after = mappings()?;
	let mut output = Vec::with_capacity(
		HEADER_BYTES + maps_before.len() + maps_after.len() + payload.len(),
	);
	output.extend_from_slice(&OUTPUT_MAGIC);
	output.extend_from_slice(&(count as u32).to_le_bytes());
	output.extend_from_slice(&before.to_le_bytes());
	output.extend_from_slice(&after.to_le_bytes());
	output.extend_from_slice(&(maps_before.len() as u32).to_le_bytes());
	output.extend_from_slice(&(maps_after.len() as u32).to_le_bytes());
	output.extend_from_slice(&maps_before);
	output.extend_from_slice(&maps_after);
	output.extend_from_slice(&payload);
	Ok(output)
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
