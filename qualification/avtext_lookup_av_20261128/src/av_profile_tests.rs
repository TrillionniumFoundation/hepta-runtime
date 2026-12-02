// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Controls for original pixel scaling and bounded audio normalization.

use super::*;

#[test]
fn pixel_endpoints_use_original_scale() {
	let x = normalize_pixels(&[0, 255, 128]);
	assert_eq!(x[0].to_bits(), (-1.0_f32).to_bits());
	assert_eq!(x[1].to_bits(), 1.0_f32.to_bits());
	assert_eq!(x[2].to_bits(), (128.0_f32 / 127.5_f32 - 1.0_f32).to_bits());
}

#[test]
fn audio_uses_channel_mean_then_standard_deviation() {
	let audio = vec![5.0_f32; AUDIO_WIDTH * 2];
	let mean = vec![1.0_f32; AUDIO_WIDTH];
	let std = vec![2.0_f32; AUDIO_WIDTH];
	assert_eq!(
		normalize_audio(&audio, &mean, &std).unwrap(),
		vec![2.0_f32; AUDIO_WIDTH * 2]
	);
	let mut bad = std;
	bad[3] = 0.0;
	assert!(normalize_audio(&audio, &mean, &bad)
		.unwrap_err()
		.contains("historical floor"));
}

#[test]
fn profile_refuses_short_or_undeclared_inputs() {
	assert!(decode(b"AVINPUT1").err().unwrap().contains("magic/length"));
	assert!(decode(&vec![0; INPUT_BYTES])
		.err()
		.unwrap()
		.contains("magic/length"));
}
