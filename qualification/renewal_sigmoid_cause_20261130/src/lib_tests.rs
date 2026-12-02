// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

fn frame(values: &[f64]) -> Vec<u8> {
	let mut bytes = INPUT_MAGIC.to_vec();
	bytes.extend_from_slice(&(values.len() as u32).to_le_bytes());
	for value in values {
		bytes.extend_from_slice(&value.to_le_bytes());
		bytes.extend_from_slice(&1_f64.to_le_bytes());
	}
	bytes
}

#[test]
fn signed_zero_and_clip_words_are_preserved() {
	let negative = trace(-0., 1.).unwrap();
	assert_eq!(negative[0].to_bits(), 1_u64 << 63);
	assert_eq!(negative[1].to_bits(), 1_u64 << 63);
	assert_eq!(negative[2].to_bits(), 0);
	assert_eq!(negative[3], 1.);
	assert_eq!(negative[4], 2.);
	assert_eq!(negative[5], 0.5);
	assert_eq!(negative[7].to_bits(), 0);
	assert_eq!(negative[9].to_bits(), 0);
	assert_eq!(negative[10], 1.);
	assert_eq!(negative[14].to_bits(), 0);
	assert_eq!(negative[16].to_bits(), 0);
	assert_eq!(trace(0., 1.).unwrap()[2].to_bits(), 1_u64 << 63);
	assert_eq!(trace(f64::MAX, 1.).unwrap()[1], 700.);
	assert_eq!(trace(-f64::MAX, 1.).unwrap()[1], -700.);
}

#[test]
fn incomplete_trailing_nonfinite_and_overlimit_frames_are_refused() {
	assert!(handle(&frame(&[])).is_err());
	let mut trailing = frame(&[0.]);
	trailing.push(0);
	assert!(handle(&trailing).is_err());
	assert!(handle(&trailing[..18]).is_err());
	assert!(handle(&frame(&[0., f64::NAN])).is_err());
	assert!(handle(&frame(&[f64::INFINITY])).is_err());
	assert!(handle(&frame(&vec![0.; MAX_WORDS + 1])).is_err());
}

#[test]
fn bounded_wire_echo_is_little_endian_and_has_both_csr_observations() {
	let words = [0., -0., f64::from_bits(1)];
	let output = handle(&frame(&words)).unwrap();
	let before_len = u32::from_le_bytes(output[20..24].try_into().unwrap()) as usize;
	let after_len = u32::from_le_bytes(output[24..28].try_into().unwrap()) as usize;
	assert!(before_len <= MAPS_CAP && after_len <= MAPS_CAP);
	let payload = HEADER_BYTES + before_len + after_len;
	assert_eq!(output.len(), payload + words.len() * TRACE_WORDS * 8);
	assert_eq!(output[..8], OUTPUT_MAGIC);
	assert_eq!(u32::from_le_bytes(output[8..12].try_into().unwrap()), 3);
	for bytes in [&output[12..16], &output[16..20]] {
		assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()) & 0xe040, 0);
	}
	for (index, word) in words.iter().enumerate() {
		let start = payload + index * TRACE_WORDS * 8;
		assert_eq!(&output[start..start + 8], &word.to_le_bytes());
	}
}
