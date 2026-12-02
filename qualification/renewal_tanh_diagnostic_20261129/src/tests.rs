// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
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
use super::*;

fn frame(words: &[u64]) -> Vec<u8> {
	let mut raw = INPUT_MAGIC.to_vec();
	raw.extend_from_slice(&(words.len() as u32).to_le_bytes());
	for word in words {
		raw.extend_from_slice(&word.to_le_bytes());
	}
	raw
}

#[test]
fn exact_finite_words_include_both_zeros_subnormals_and_extrema() {
	let words = [
		0,
		1 << 63,
		1,
		(1 << 63) | 1,
		0x7fefffffffffffff,
		0xffefffffffffffff,
	];
	let decoded = parse(&frame(&words)).unwrap();
	assert_eq!(
		decoded.iter().map(|x| x.to_bits()).collect::<Vec<_>>(),
		words
	);
}

#[test]
fn malformed_count_extent_and_nonfinite_inputs_refuse_before_evaluation() {
	assert!(parse(&frame(&[])).is_err());
	assert!(parse(&frame(&vec![0; LIMIT + 1])).is_err());
	for word in [0x7ff0000000000000, 0xfff0000000000000, 0x7ff8000000000000] {
		assert!(parse(&frame(&[word])).is_err());
	}
	let mut raw = frame(&[0]);
	raw.push(0);
	assert!(parse(&raw).is_err());
	raw.pop();
	raw[0] ^= 1;
	assert!(parse(&raw).is_err());
	assert!(parse(b"short").is_err());
}
