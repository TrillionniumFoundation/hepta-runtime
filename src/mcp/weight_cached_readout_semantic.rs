// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed cached-readout arithmetic. This module grants no artifact authority.
//!
//! There are two deliberately separate computations: an exact-real dyadic
//! pair-gap certificate and an explicitly ordered software IEEE binary32
//! observation. Neither is a Torch/HIP bitwise-equivalence or NDU certificate.

use anyhow::{ensure, Result};
use num_bigint::{BigInt, BigUint, Sign};
use serde::Serialize;
use std::time::Instant;

pub const PROFILE: &str = "hepta.laya.cached-readout-exact-and-software-f32.v1";
pub const ROWS: usize = 32;
pub const OPTIONS: usize = 7;
pub const WIDTH: usize = 768;
pub const HEADS: usize = ROWS * OPTIONS;
pub const PAIRS: usize = ROWS * (OPTIONS - 1);
pub const FIRST_LAYER_WORDS: usize = WIDTH * WIDTH;
pub const ACT_WORDS: usize = 2 * 256;
const UNIT_EXPONENT: usize = 149;
const SIGN: u32 = 0x8000_0000;

/// Owner authentication must bind these slices to captured, immutable bytes.
/// The type is not RPC-deserializable and does not carry an acceptance verdict.
pub struct Packet<'a> {
	pub hidden: &'a [u32],
	pub targets: &'a [u8],
	pub base_weight: &'a [u32],
	pub base_bias: u32,
	pub parent_a: &'a [u32],
	pub candidate_a: &'a [u32],
	pub fixed_b: u32,
	pub parent_merged_head: &'a [u32],
	pub frozen_merged_first_layer: &'a [u32],
	pub frozen_merged_act: &'a [u32],
}

#[derive(Debug, Serialize)]
pub struct ExactDyadic {
	pub numerator_decimal: String,
	/// The represented value is numerator * 2^(-denominator_power_of_two).
	pub denominator_power_of_two: u32,
}

fn dyadic(value: &BigInt, scale: u32) -> ExactDyadic {
	ExactDyadic {
		numerator_decimal: value.to_string(),
		denominator_power_of_two: scale,
	}
}

#[derive(Debug, Serialize)]
pub struct Report {
	pub profile: &'static str,
	pub examples: usize,
	pub option_heads: usize,
	pub pair_constraints: usize,
	pub changed_a_words: usize,
	pub exact_real_before_pair_loss: ExactDyadic,
	pub exact_real_after_pair_loss: ExactDyadic,
	pub exact_real_pair_loss_gain: ExactDyadic,
	pub exact_real_strict_gain: bool,
	pub software_f32_before_pair_loss: ExactDyadic,
	pub software_f32_after_pair_loss: ExactDyadic,
	pub software_f32_pair_loss_gain: ExactDyadic,
	pub software_f32_strict_gain: bool,
	pub software_f32_before_logits_bits: Vec<u32>,
	pub software_f32_after_logits_bits: Vec<u32>,
	pub software_f32_before_correct: usize,
	pub software_f32_after_correct: usize,
	pub software_merged_parent_matches_supplied_words: bool,
	pub software_merged_delta_squared: ExactDyadic,
	pub parent_head_squared: ExactDyadic,
	pub all_three_parent_layers_squared: ExactDyadic,
	pub exact_software_merged_per_layer_within_one_over_200: bool,
	pub exact_software_merged_global_within_one_over_400: bool,
	pub conditional_cached_profile_passed: bool,
	pub original_torch_norm_report_reproduced: bool,
	pub actual_torch_hip_operator_reproduced: bool,
	pub input_feature_provenance_verified_by_arithmetic: bool,
	pub end_to_end_value_proven: bool,
	pub independent_holdout_proven: bool,
	pub ndu_value_proven: bool,
	pub activation_authority: bool,
}

fn deadline(now: Instant) -> Result<()> {
	ensure!(
		Instant::now() < now,
		"cached-readout arithmetic deadline expired"
	);
	Ok(())
}

/// Decode a finite binary32 word as an exact integer in units of 2^-149.
/// Signed zero remains a word-level property; its numerical integer is zero.
pub fn f32_units(bits: u32) -> Result<BigInt> {
	let exponent = (bits >> 23) & 0xff;
	ensure!(
		exponent != 0xff,
		"cached readout refuses nonfinite F32 words"
	);
	let fraction = bits & 0x7f_ffff;
	let magnitude = if exponent == 0 {
		BigInt::from(fraction)
	} else {
		BigInt::from(fraction | 0x80_0000) << (exponent - 1) as usize
	};
	Ok(if bits & SIGN == 0 {
		magnitude
	} else {
		-magnitude
	})
}

/// Round an exact dyadic to IEEE binary32, nearest with ties to even.
/// Gradual underflow is explicit. Overflow is a refused computation, never an
/// accepted infinite prediction. zero_negative applies only to exact zero.
fn round_f32(value: &BigInt, scale: usize, zero_negative: bool) -> Result<u32> {
	let magnitude = value.magnitude();
	if magnitude == &BigUint::from(0_u8) {
		return Ok(if zero_negative { SIGN } else { 0 });
	}
	let sign = if value.sign() == Sign::Minus { SIGN } else { 0 };
	let mut exponent = magnitude.bits() as i64 - 1 - scale as i64;
	ensure!(exponent <= 127, "software F32 arithmetic overflow");
	let subnormal = exponent < -126;
	let quantum_exponent = if subnormal { -149 } else { exponent - 23 };
	let discard = scale as i64 + quantum_exponent;
	let mut rounded = if discard <= 0 {
		magnitude << (-discard) as usize
	} else {
		let discard = discard as usize;
		let mut quotient = magnitude >> discard;
		let remainder = magnitude - (&quotient << discard);
		let half = BigUint::from(1_u8) << (discard - 1);
		if remainder > half || (remainder == half && quotient.bit(0)) {
			quotient += BigUint::from(1_u8);
		}
		quotient
	};
	if rounded == BigUint::from(0_u8) {
		return Ok(sign);
	}
	if subnormal {
		ensure!(rounded.bits() <= 24, "subnormal RNE width invariant");
		let digits = rounded.to_u32_digits();
		ensure!(
			digits.len() == 1 && digits[0] <= 0x80_0000,
			"subnormal RNE endpoint invariant"
		);
		return Ok(sign | digits[0]);
	}
	if rounded.bits() == 25 {
		ensure!(
			rounded == (BigUint::from(1_u8) << 24),
			"RNE significand carry invariant"
		);
		rounded >>= 1;
		exponent += 1;
	}
	ensure!(exponent <= 127, "software F32 rounding overflow");
	let digits = rounded.to_u32_digits();
	ensure!(
		digits.len() == 1 && (0x80_0000..=0xff_ffff).contains(&digits[0]),
		"normal RNE significand invariant"
	);
	Ok(sign | (((exponent + 127) as u32) << 23) | (digits[0] - 0x80_0000))
}

pub fn software_mul(a: u32, b: u32) -> Result<u32> {
	let value = f32_units(a)? * f32_units(b)?;
	round_f32(&value, 2 * UNIT_EXPONENT, (a ^ b) & SIGN != 0)
}

pub fn software_add(a: u32, b: u32) -> Result<u32> {
	let value = f32_units(a)? + f32_units(b)?;
	// For exact cancellation under RNE, only -0 + -0 is a negative zero.
	round_f32(&value, UNIT_EXPONENT, a == SIGN && b == SIGN)
}

fn sum_squared_words(words: &[u32], until: Instant) -> Result<BigInt> {
	let mut sum = BigInt::from(0_u8);
	for (index, bits) in words.iter().enumerate() {
		if index % 1024 == 0 {
			deadline(until)?;
		}
		let value = f32_units(*bits)?;
		sum += &value * &value;
	}
	Ok(sum)
}

fn exact_pair_loss(logits: &[BigInt], targets: &[u8], scale: usize) -> BigInt {
	let desired = BigInt::from(1_u8) << scale;
	let mut loss = BigInt::from(0_u8);
	for (row, target) in logits.chunks_exact(OPTIONS).zip(targets) {
		for (option, value) in row.iter().enumerate() {
			if option != usize::from(*target) {
				let error = &row[usize::from(*target)] - value - &desired;
				loss += &error * &error;
			}
		}
	}
	loss
}

fn software_correct(logits: &[u32], targets: &[u8]) -> Result<usize> {
	let mut correct = 0;
	for (row, target) in logits.chunks_exact(OPTIONS).zip(targets) {
		let mut best = 0;
		let mut best_value = f32_units(row[0])?;
		for (option, word) in row.iter().enumerate().skip(1) {
			let value = f32_units(*word)?;
			if value > best_value {
				best = option;
				best_value = value;
			}
		}
		correct += usize::from(best == usize::from(*target));
	}
	Ok(correct)
}

/// Evaluate exactly this finite cached-input profile under one caller deadline.
/// The owner must independently authenticate every input and actual artifact.
pub fn evaluate(packet: &Packet<'_>, until: Instant) -> Result<Report> {
	deadline(until)?;
	ensure!(
		packet.hidden.len() == HEADS * WIDTH && packet.targets.len() == ROWS,
		"cached readout requires 32 grouped seven-option inputs of width 768"
	);
	ensure!(
		packet.targets.iter().all(|value| *value < OPTIONS as u8),
		"invalid grouped target"
	);
	ensure!(
		[
			packet.base_weight.len(),
			packet.parent_a.len(),
			packet.candidate_a.len(),
			packet.parent_merged_head.len(),
		]
		.iter()
		.all(|size| *size == WIDTH),
		"cached head parameter shape differs"
	);
	ensure!(
		packet.frozen_merged_first_layer.len() == FIRST_LAYER_WORDS
			&& packet.frozen_merged_act.len() == ACT_WORDS,
		"complete three-layer norm references required"
	);
	let b = f32_units(packet.fixed_b)?;
	ensure!(b != BigInt::from(0_u8), "fixed rank-one B must be nonzero");
	let bias = f32_units(packet.base_bias)?;
	let mut base = Vec::with_capacity(WIDTH);
	let mut parent_a = Vec::with_capacity(WIDTH);
	let mut candidate_a = Vec::with_capacity(WIDTH);
	let mut norm_delta = BigInt::from(0_u8);
	let mut parent_matches = true;
	let mut changed = 0;
	for index in 0..WIDTH {
		if index % 64 == 0 {
			deadline(until)?;
		}
		base.push(f32_units(packet.base_weight[index])?);
		parent_a.push(f32_units(packet.parent_a[index])?);
		candidate_a.push(f32_units(packet.candidate_a[index])?);
		changed += usize::from(packet.parent_a[index] != packet.candidate_a[index]);
		let parent_merged = software_add(
			packet.base_weight[index],
			software_mul(packet.fixed_b, packet.parent_a[index])?,
		)?;
		let candidate_merged = software_add(
			packet.base_weight[index],
			software_mul(packet.fixed_b, packet.candidate_a[index])?,
		)?;
		parent_matches &= parent_merged == packet.parent_merged_head[index];
		let delta = f32_units(candidate_merged)? - f32_units(packet.parent_merged_head[index])?;
		norm_delta += &delta * &delta;
	}
	ensure!(
		(1..=WIDTH).contains(&changed),
		"candidate must change one through 768 A words"
	);
	let head_norm = sum_squared_words(packet.parent_merged_head, until)?;
	ensure!(
		head_norm > BigInt::from(0_u8),
		"parent head norm must be positive"
	);
	let first_norm = sum_squared_words(packet.frozen_merged_first_layer, until)?;
	let act_norm = sum_squared_words(packet.frozen_merged_act, until)?;
	ensure!(
		first_norm > BigInt::from(0_u8) && act_norm > BigInt::from(0_u8),
		"each frozen parent layer norm must be positive"
	);
	let all_norm = &head_norm + first_norm + act_norm;
	let head_within = &norm_delta * BigInt::from(40_000_u32) <= head_norm;
	let global_within = &norm_delta * BigInt::from(160_000_u32) <= all_norm;
	let unit = BigInt::from(1_u8) << UNIT_EXPONENT;
	let bias_base = &bias * &unit;
	let mut exact_before = Vec::with_capacity(HEADS);
	let mut exact_after = Vec::with_capacity(HEADS);
	let mut soft_before = Vec::with_capacity(HEADS);
	let mut soft_after = Vec::with_capacity(HEADS);
	for hidden in packet.hidden.chunks_exact(WIDTH) {
		deadline(until)?;
		let mut exact_base = bias_base.clone();
		let mut exact_parent_inner = BigInt::from(0_u8);
		let mut exact_candidate_inner = BigInt::from(0_u8);
		let mut soft_base = 0_u32;
		let mut soft_parent_inner = 0_u32;
		let mut soft_candidate_inner = 0_u32;
		for (index, word) in hidden.iter().enumerate() {
			if index % 64 == 0 {
				deadline(until)?;
			}
			let h = f32_units(*word)?;
			exact_base += &base[index] * &h;
			exact_parent_inner += &parent_a[index] * &h;
			exact_candidate_inner += &candidate_a[index] * &h;
			soft_base = software_add(soft_base, software_mul(packet.base_weight[index], *word)?)?;
			soft_parent_inner = software_add(
				soft_parent_inner,
				software_mul(packet.parent_a[index], *word)?,
			)?;
			soft_candidate_inner = software_add(
				soft_candidate_inner,
				software_mul(packet.candidate_a[index], *word)?,
			)?;
		}
		exact_before.push(&exact_base * &unit + &b * exact_parent_inner);
		exact_after.push(&exact_base * &unit + &b * exact_candidate_inner);
		soft_base = software_add(soft_base, packet.base_bias)?;
		soft_before.push(software_add(
			soft_base,
			software_mul(packet.fixed_b, soft_parent_inner)?,
		)?);
		soft_after.push(software_add(
			soft_base,
			software_mul(packet.fixed_b, soft_candidate_inner)?,
		)?);
	}
	deadline(until)?;
	let exact_before_loss = exact_pair_loss(&exact_before, packet.targets, 3 * UNIT_EXPONENT);
	let exact_after_loss = exact_pair_loss(&exact_after, packet.targets, 3 * UNIT_EXPONENT);
	let exact_gain = &exact_before_loss - &exact_after_loss;
	let before_units = soft_before
		.iter()
		.map(|word| f32_units(*word))
		.collect::<Result<Vec<_>>>()?;
	let after_units = soft_after
		.iter()
		.map(|word| f32_units(*word))
		.collect::<Result<Vec<_>>>()?;
	let soft_before_loss = exact_pair_loss(&before_units, packet.targets, UNIT_EXPONENT);
	let soft_after_loss = exact_pair_loss(&after_units, packet.targets, UNIT_EXPONENT);
	let soft_gain = &soft_before_loss - &soft_after_loss;
	let exact_positive = exact_gain > BigInt::from(0_u8);
	let soft_positive = soft_gain > BigInt::from(0_u8);
	let before_correct = software_correct(&soft_before, packet.targets)?;
	let after_correct = software_correct(&soft_after, packet.targets)?;
	deadline(until)?;
	Ok(Report {
		profile: PROFILE,
		examples: ROWS,
		option_heads: HEADS,
		pair_constraints: PAIRS,
		changed_a_words: changed,
		exact_real_before_pair_loss: dyadic(&exact_before_loss, 895),
		exact_real_after_pair_loss: dyadic(&exact_after_loss, 895),
		exact_real_pair_loss_gain: dyadic(&exact_gain, 895),
		exact_real_strict_gain: exact_positive,
		software_f32_before_pair_loss: dyadic(&soft_before_loss, 299),
		software_f32_after_pair_loss: dyadic(&soft_after_loss, 299),
		software_f32_pair_loss_gain: dyadic(&soft_gain, 299),
		software_f32_strict_gain: soft_positive,
		software_f32_before_logits_bits: soft_before,
		software_f32_after_logits_bits: soft_after,
		software_f32_before_correct: before_correct,
		software_f32_after_correct: after_correct,
		software_merged_parent_matches_supplied_words: parent_matches,
		software_merged_delta_squared: dyadic(&norm_delta, 298),
		parent_head_squared: dyadic(&head_norm, 298),
		all_three_parent_layers_squared: dyadic(&all_norm, 298),
		exact_software_merged_per_layer_within_one_over_200: head_within,
		exact_software_merged_global_within_one_over_400: global_within,
		conditional_cached_profile_passed: parent_matches
			&& head_within
			&& global_within
			&& exact_positive
			&& soft_positive,
		original_torch_norm_report_reproduced: false,
		actual_torch_hip_operator_reproduced: false,
		input_feature_provenance_verified_by_arithmetic: false,
		end_to_end_value_proven: false,
		independent_holdout_proven: false,
		ndu_value_proven: false,
		activation_authority: false,
	})
}

#[cfg(test)]
#[path = "weight_cached_readout_semantic_tests.rs"]
mod tests;
