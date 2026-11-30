// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Isolated finite-f64 transcription of NumPy 2.3.5's table/FMA tanh path.
//! Derived coefficient data retains NumPy's BSD-3-Clause notice separately.

mod coefficients;

pub const MAX_WORDS: usize = 4096;
pub const MAX_INPUT_BYTES: usize = 12 + 8 * MAX_WORDS;
pub const MAX_OUTPUT_BYTES: usize = 20 + 32 * MAX_WORDS;
const SIGN: u64 = 0x8000_0000_0000_0000;

#[derive(Debug, Clone, Copy)]
pub struct UnaryRecord {
	pub input: u64,
	pub fused: u64,
	pub unfused: u64,
	pub interval: u64,
}

/// The two signed-i32 lane clamps in the original are equivalent here because
/// every masked low lane is zero, including after the exact subtraction.
pub fn interval_finite(x: f64) -> Result<usize, &'static str> {
	if !x.is_finite() {
		return Err("finite input required");
	}
	let masked = (x.to_bits() & 0x7ff8_0000_0000_0000) as i64;
	let offset = masked - 0x3fc0_0000_0000_0000_i64;
	Ok((offset.clamp(0, 0x0078_0000_0000_0000_i64) as u64 >> 51) as usize)
}

/// black_box makes the rounded intermediate observable to this diagnostic.
/// A separate cancellation control verifies that the ablation is not fused.
pub fn unfused_mul_add(left: f64, right: f64, addend: f64) -> f64 {
	std::hint::black_box(left * right) + addend
}

pub fn evaluate_finite(x: f64) -> Result<UnaryRecord, &'static str> {
	let interval = interval_finite(x)?;
	let coefficient = |row: usize| f64::from_bits(coefficients::WORDS[row][interval]);
	let y = x.abs() - coefficient(0);
	let mut fused = coefficient(17);
	let mut unfused = coefficient(17);
	for row in (1..=16).rev() {
		fused = fused.mul_add(y, coefficient(row));
		unfused = unfused_mul_add(unfused, y, coefficient(row));
	}
	let sign = x.to_bits() & SIGN;
	Ok(UnaryRecord {
		input: x.to_bits(),
		fused: fused.to_bits() | sign,
		unfused: unfused.to_bits() | sign,
		interval: interval as u64,
	})
}

/// Parse the entire bounded frame before evaluating any unary input.
pub fn parse_frame(raw: &[u8]) -> Result<Vec<f64>, &'static str> {
	if raw.len() < 12 || raw.len() > MAX_INPUT_BYTES || &raw[..8] != b"HTACMP1\0" {
		return Err("input frame extent or magic");
	}
	let count_bytes: [u8; 4] = raw[8..12].try_into().map_err(|_| "count extent")?;
	let count = u32::from_le_bytes(count_bytes) as usize;
	if count == 0 || count > MAX_WORDS || raw.len() != 12 + count * 8 {
		return Err("input frame count");
	}
	let mut values = Vec::with_capacity(count);
	for bytes in raw[12..].chunks_exact(8) {
		let word: [u8; 8] = bytes.try_into().map_err(|_| "word extent")?;
		let value = f64::from_bits(u64::from_le_bytes(word));
		if !value.is_finite() {
			return Err("nonfinite input word");
		}
		values.push(value);
	}
	Ok(values)
}

pub fn encode_response(records: &[UnaryRecord], before: u32, after: u32) -> Vec<u8> {
	let mut output = Vec::with_capacity(20 + 32 * records.len());
	output.extend_from_slice(b"HTACMR1\0");
	output.extend_from_slice(&(records.len() as u32).to_le_bytes());
	output.extend_from_slice(&before.to_le_bytes());
	output.extend_from_slice(&after.to_le_bytes());
	for record in records {
		for word in [record.input, record.fused, record.unfused, record.interval] {
			output.extend_from_slice(&word.to_le_bytes());
		}
	}
	output
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod lib_tests;
