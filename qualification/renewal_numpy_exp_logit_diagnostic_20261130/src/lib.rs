// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Scalar transcription of the pinned SVML F64 exp fast path for [-700,700].
//! Requires round-to-nearest and gradual underflow. No model or parameter edits.
//! The directed first FMA is replaced by an exact dyadic-integer floor, not RN.

mod constants;

pub const MAX_WORDS: usize = 100_000;
pub const MAX_INPUT_BYTES: usize = 12 + MAX_WORDS * 8;

#[derive(Debug, Clone, Copy)]
pub struct ExpRecord {
	pub value: f64,
	pub grid_index: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct LogitRecord {
	pub input: u64,
	pub clipped_exp_argument: u64,
	pub exp: u64,
	pub belief: u64,
	pub score4: u64,
	pub score5: u64,
	pub grid_index: i64,
}

/// Exact q=floor(16*x*L), where L is the source's binary64 log2(e) constant.
/// The 53x53-bit product fits u128. Large shifts are handled without shifting
/// by the integer width. Negative inputs use floor, not truncation toward zero.
pub fn exact_grid_index(x: f64) -> Result<i64, &'static str> {
	if !x.is_finite() || !(-700.0..=700.0).contains(&x) {
		return Err("finite clipped exp argument required");
	}
	debug_assert_eq!(constants::SHIFT_A, 0x42f8_0000_0000_3ff0);
	let bits = x.to_bits();
	let negative = bits >> 63 != 0;
	let exponent = ((bits >> 52) & 0x7ff) as i32;
	let fraction = bits & ((1_u64 << 52) - 1);
	let (mantissa, power) = if exponent == 0 {
		(fraction, -1074)
	} else {
		(fraction | (1_u64 << 52), exponent - 1023 - 52)
	};
	if mantissa == 0 {
		return Ok(0);
	}
	let l_mantissa = (constants::LOG2_E & ((1_u64 << 52) - 1)) | (1_u64 << 52);
	let product = (mantissa as u128)
		.checked_mul(l_mantissa as u128)
		.ok_or("dyadic product overflow")?;
	let shift = u32::try_from(48 - power).map_err(|_| "bounded exponent invariant")?;
	let (whole, remainder) = if shift >= 128 {
		(0, true)
	} else {
		let mask = (1_u128 << shift) - 1;
		(product >> shift, product & mask != 0)
	};
	let whole = i64::try_from(whole).map_err(|_| "bounded grid quotient")?;
	let q = if negative {
		-whole - i64::from(remainder)
	} else {
		whole
	};
	if !(-16160..=16160).contains(&q) {
		return Err("clipped grid index invariant");
	}
	Ok(q)
}

/// Equivalent per-lane operation order to the pinned fast path on this domain.
/// This is not a correctly-rounded mathematical exp or all-finite exp claim.
pub fn evaluate_clipped(x: f64) -> Result<ExpRecord, &'static str> {
	let q = exact_grid_index(x)?;
	let n = (q as f64) * 0.0625;
	let index = q.rem_euclid(16) as usize;
	let word = f64::from_bits;
	let r_hi = (-n).mul_add(word(constants::LN2_HI), x);
	let r_lo = (-n).mul_add(word(constants::LN2_LO), r_hi);
	let r = word(r_lo.to_bits() & constants::R_MASK);
	let r2 = r * r;
	let p56 = word(constants::C6).mul_add(r, word(constants::C5));
	let p34 = word(constants::C4).mul_add(r, word(constants::C3));
	let p12 = word(constants::C2).mul_add(r, word(constants::C1));
	let p36 = p56.mul_add(r2, p34);
	let p16 = p36.mul_add(r2, p12);
	let p = r.mul_add(p16, word(constants::TLR[index]));
	let th = word(constants::TH[index]);
	let t = p.mul_add(th, th);
	let scale_exponent = q.div_euclid(16) + 1023;
	if !(1..2047).contains(&scale_exponent) {
		return Err("normal power-of-two scale required");
	}
	let scale = word((scale_exponent as u64) << 52);
	let value = t * scale;
	if !value.is_normal() || value <= 0.0 {
		return Err("positive normal clipped exp output required");
	}
	Ok(ExpRecord {
		value,
		grid_index: q,
	})
}

pub fn evaluate_logit(logit: f64) -> Result<LogitRecord, &'static str> {
	if !logit.is_finite() {
		return Err("finite original logit required");
	}
	let argument = -logit.clamp(-700.0, 700.0);
	let exp = evaluate_clipped(argument)?;
	let belief = 1.0 / (1.0 + exp.value);
	let score4 = 1.0 - 2.0 * belief;
	let score5 = 2.0 * belief - 1.0;
	Ok(LogitRecord {
		input: logit.to_bits(),
		clipped_exp_argument: argument.to_bits(),
		exp: exp.value.to_bits(),
		belief: belief.to_bits(),
		score4: score4.to_bits(),
		score5: score5.to_bits(),
		grid_index: exp.grid_index,
	})
}

pub fn parse_frame(bytes: &[u8]) -> Result<Vec<f64>, &'static str> {
	if bytes.len() < 12 || &bytes[..8] != b"HXPCMP1\0" {
		return Err("clipped-exp frame header");
	}
	let mut count_bytes = [0_u8; 4];
	count_bytes.copy_from_slice(&bytes[8..12]);
	let count = u32::from_le_bytes(count_bytes) as usize;
	if count == 0 || count > MAX_WORDS || bytes.len() != 12 + count * 8 {
		return Err("clipped-exp full frame extent");
	}
	let mut values = Vec::with_capacity(count);
	for chunk in bytes[12..].chunks_exact(8) {
		let mut word = [0_u8; 8];
		word.copy_from_slice(chunk);
		let value = f64::from_le_bytes(word);
		if !value.is_finite() {
			return Err("nonfinite logit frame");
		}
		values.push(value);
	}
	Ok(values)
}

pub fn encode_response(records: &[LogitRecord], before: u32, after: u32) -> Vec<u8> {
	let mut output = Vec::with_capacity(20 + 56 * records.len());
	output.extend(b"HXPCMR1\0");
	output.extend((records.len() as u32).to_le_bytes());
	output.extend(before.to_le_bytes());
	output.extend(after.to_le_bytes());
	for record in records {
		for value in [
			record.input,
			record.clipped_exp_argument,
			record.exp,
			record.belief,
			record.score4,
			record.score5,
			record.grid_index as u64,
		] {
			output.extend(value.to_le_bytes());
		}
	}
	output
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;
