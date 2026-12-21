// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! WFN1 transport for the existing exact F32 update budget, with no execution.
//! The original cohort cap and exact Rust verdict remain mandatory conjuncts.

use super::{check_pairs, validate_radius, MAX_ELEMENTS};
use anyhow::{bail, Result};

pub(crate) const FUNCTION: &str = "wsp_f32_delta_norm";
pub(crate) const SOURCE_SHA256: &str =
	"07c7c01b51c4f4421202d47ad6622cc14831bf716016930dd6d3b6fddd4d5c88";

/// Original F64 radius semantics, converted without floating multiplication.
/// Integer S <= r^2*2^298 iff S <= floor(r^2*2^298). A bound wider than
/// 576 bits may be clipped because every admitted S is strictly below 2^569.
pub(super) fn cap_bytes(radius: f64) -> Result<[u8; 72]> {
	validate_radius(radius)?;
	let bits = radius.to_bits();
	let exponent = ((bits >> 52) & 0x7ff) as i32;
	let fraction = bits & ((1_u64 << 52) - 1);
	let (mantissa, power) = if exponent == 0 {
		(fraction, -1074)
	} else {
		(fraction | (1_u64 << 52), exponent - 1075)
	};
	let square = u128::from(mantissa) * u128::from(mantissa);
	let shift = 2 * power + 298;
	let mut result = [0_u8; 72];
	if square == 0 {
		return Ok(result);
	}
	if shift < 0 {
		let distance = (-shift) as u32;
		let integral = if distance >= 128 {
			0
		} else {
			square >> distance
		};
		result[..16].copy_from_slice(&integral.to_le_bytes());
		return Ok(result);
	}
	let width = 128 - square.leading_zeros() as usize;
	let shift = shift as usize;
	if width + shift > 576 {
		return Ok([0xff_u8; 72]);
	}
	for bit in 0..width {
		if (square >> bit) & 1 != 0 {
			let position = bit + shift;
			result[position / 8] |= 1 << (position % 8);
		}
	}
	Ok(result)
}

fn scaled_integer(text: &str) -> Result<[u8; 72]> {
	if text.is_empty() || text.len() > 144 {
		bail!("exact F32 reference integer has an invalid extent");
	}
	let mut result = [0_u8; 72];
	for (index, byte) in text.bytes().rev().enumerate() {
		let digit = match byte {
			b'0'..=b'9' => byte - b'0',
			b'a'..=b'f' => byte - b'a' + 10,
			_ => bail!("exact F32 reference integer is not lowercase hexadecimal"),
		};
		result[index / 2] |= digit << (4 * (index % 2));
	}
	Ok(result)
}

pub(crate) struct Plan {
	pub wire: Vec<u8>,
	pub expected_output: [u8; 80],
}

impl Plan {
	pub(crate) fn new(pairs: &[(f32, f32)], radius: f64) -> Result<Self> {
		if pairs.is_empty() || pairs.len() > MAX_ELEMENTS {
			bail!("owned native norm retains the original 1..1024 element limit");
		}
		let reference = check_pairs(pairs.iter().copied(), radius)?;
		if !reference.within_budget {
			bail!("original exact F32 budget failed before native measurement");
		}
		let count = pairs.len() as u32;
		let changed = pairs
			.iter()
			.filter(|(a, b)| a.to_bits() != b.to_bits())
			.count() as u32;
		let mut wire = Vec::with_capacity(80 + 8 * pairs.len());
		wire.extend_from_slice(b"WFN1");
		wire.extend_from_slice(&count.to_le_bytes());
		for (before, after) in pairs {
			wire.extend_from_slice(&before.to_bits().to_le_bytes());
			wire.extend_from_slice(&after.to_bits().to_le_bytes());
		}
		wire.extend_from_slice(&cap_bytes(radius)?);
		let mut expected_output = [0_u8; 80];
		expected_output[..72]
			.copy_from_slice(&scaled_integer(&reference.squared_update_units_hex)?);
		expected_output[72..76].copy_from_slice(&changed.to_le_bytes());
		expected_output[76..80].copy_from_slice(&count.to_le_bytes());
		Ok(Self {
			wire,
			expected_output,
		})
	}

	pub(crate) fn admit(&self, core_code: u32, returned_input: &[u8], output: &[u8]) -> Result<()> {
		if core_code != 1 {
			bail!("native F32 norm FAIL/UNKNOWN cannot admit an artifact or activation");
		}
		if returned_input != self.wire.as_slice() || output != self.expected_output.as_slice() {
			bail!("native F32 norm changed its input or disagreed with the original exact budget");
		}
		Ok(())
	}
}

#[cfg(test)]
#[path = "weight_norm_native_wire_tests.rs"]
mod tests;
