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

//! Boundary, signed-word, framing and deliberately unfused controls.

use super::*;

#[test]
fn all_interval_boundaries_include_the_correct_side() {
	let boundaries = [
		0.1875_f64, 0.25, 0.375, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0, 12.0, 16.0, 24.0,
	];
	for (position, value) in boundaries.into_iter().enumerate() {
		let below = f64::from_bits(value.to_bits() - 1);
		let above = f64::from_bits(value.to_bits() + 1);
		for sign in [-1.0, 1.0] {
			assert_eq!(interval_finite(sign * below), Ok(position));
			assert_eq!(interval_finite(sign * value), Ok(position + 1));
			assert_eq!(interval_finite(sign * above), Ok(position + 1));
		}
	}
	assert_eq!(interval_finite(0.125), Ok(0));
	assert_eq!(interval_finite(20.0), Ok(14));
}

#[test]
fn finite_extremes_and_signed_zero_preserve_the_defined_words() {
	for word in [
		0,
		SIGN,
		1,
		SIGN | 1,
		0x0010_0000_0000_0000,
		SIGN | 0x0010_0000_0000_0000,
	] {
		let result = evaluate_finite(f64::from_bits(word)).unwrap();
		assert_eq!(result.fused, word);
		assert_eq!(result.unfused, word);
	}
	for value in [24.0_f64, f64::MAX, -24.0, -f64::MAX] {
		let result = evaluate_finite(value).unwrap();
		assert_eq!(result.interval, 15);
		assert_eq!(result.fused, 1.0_f64.copysign(value).to_bits());
		assert_eq!(result.unfused, result.fused);
	}
}

#[test]
fn nonfinite_words_are_rejected_before_polynomial_evaluation() {
	for word in [
		0x7ff0_0000_0000_0000,
		0xfff0_0000_0000_0000,
		0x7ff8_0000_0000_0001,
		0x7ff0_0000_0000_0001,
	] {
		let value = f64::from_bits(word);
		assert!(interval_finite(value).is_err());
		assert!(evaluate_finite(value).is_err());
	}
}

#[test]
fn unfused_ablation_is_not_contracted_into_fma() {
	let a = std::hint::black_box(1.0 + 2.0_f64.powi(-27));
	let b = std::hint::black_box(1.0 - 2.0_f64.powi(-27));
	assert_eq!(a.mul_add(b, -1.0), -2.0_f64.powi(-54));
	assert_eq!(unfused_mul_add(a, b, -1.0).to_bits(), 0.0_f64.to_bits());
}

fn frame(words: &[u64]) -> Vec<u8> {
	let mut raw = b"HTACMP1\0".to_vec();
	raw.extend_from_slice(&(words.len() as u32).to_le_bytes());
	for word in words {
		raw.extend_from_slice(&word.to_le_bytes());
	}
	raw
}

#[test]
fn parser_rejects_wrong_magic_count_nonfinite_and_trailing_words() {
	for raw in [
		Vec::new(),
		frame(&[]),
		frame(&[0x7ff0_0000_0000_0000]),
		frame(&vec![0; MAX_WORDS + 1]),
	] {
		assert!(parse_frame(&raw).is_err());
	}
	let mut wrong_magic = frame(&[0]);
	wrong_magic[0] = b'X';
	assert!(parse_frame(&wrong_magic).is_err());
	let mut short = frame(&[0]);
	short.pop();
	assert!(parse_frame(&short).is_err());
	let mut trailing = frame(&[0]);
	trailing.extend_from_slice(&0_u64.to_le_bytes());
	assert!(parse_frame(&trailing).is_err());
}

#[test]
fn maximum_frame_and_response_have_exact_inclusive_bounds() {
	let raw = frame(&vec![SIGN; MAX_WORDS]);
	assert_eq!(raw.len(), MAX_INPUT_BYTES);
	assert_eq!(parse_frame(&raw).unwrap().len(), MAX_WORDS);
	// Repeated serialization of one record is not 4096 new primitive evaluations.
	let record = evaluate_finite(-0.0).unwrap();
	let output = encode_response(&vec![record; MAX_WORDS], 0x1f80, 0x1f80);
	assert_eq!(output.len(), MAX_OUTPUT_BYTES);
	assert_eq!(&output[..8], b"HTACMR1\0");
	assert_eq!(&output[20..28], &SIGN.to_le_bytes());
	assert_eq!(&output[28..36], &SIGN.to_le_bytes());
}
