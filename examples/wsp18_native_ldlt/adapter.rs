// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0

//! Isolated FFI adapter for the compiled HIA seven-dimensional solve.
//! All numerical factorization and triangular arithmetic lives in HIA.

unsafe extern "C" {
	fn wsp18_f0(
		input: *const u8,
		input_len: u64,
		output: *mut u8,
		output_len: u64,
		scratch: *mut u8,
		scratch_len: u64,
	) -> u64;
}

pub fn solve(g: &[[f64; 7]; 7], d: [f64; 7], ridge: f64) -> Result<[f64; 7], &'static str> {
	let mut input = [0u8; 456];
	for (index, value) in g
		.iter()
		.flatten()
		.copied()
		.chain(d)
		.chain([ridge])
		.enumerate()
	{
		input[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
	}
	let mut output = [0u8; 56];
	let mut scratch = [0u8; 560];
	// The arrays are live, initialized, non-overlapping and exclusive for this
	// synchronous call. The compiled entry validates every declared extent.
	let status = unsafe {
		wsp18_f0(
			input.as_ptr(),
			input.len() as u64,
			output.as_mut_ptr(),
			output.len() as u64,
			scratch.as_mut_ptr(),
			scratch.len() as u64,
		)
	};
	if status != 56 {
		return Err("HIA binary64 LDLT input, pivot or arithmetic refusal");
	}
	Ok(std::array::from_fn(|i| {
		let mut word = [0u8; 8];
		word.copy_from_slice(&output[i * 8..i * 8 + 8]);
		f64::from_le_bytes(word)
	}))
}
