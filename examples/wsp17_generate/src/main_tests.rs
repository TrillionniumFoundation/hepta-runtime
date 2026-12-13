// Copyright 2026 Muvon Un Limited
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

//! Generator tests exercise ranking, decoding and inverse paths.

use super::*;
fn image() -> Vec<u8> {
	let mut b = 464_u64.to_le_bytes().to_vec();
	b.extend_from_slice(HEADER);
	b.resize(SOURCE, 0);
	b[SOURCE - 4..].copy_from_slice(&1.0_f32.to_le_bytes());
	b
}
#[test]
fn native_selection() {
	assert_eq!(choose(&[99, 5, 5, 6]).unwrap(), 1);
	assert!(choose(&[-1, 0]).is_err());
	assert!(choose(&[]).is_err());
}
#[test]
fn exact_reverse_after_error_or_unwind() {
	let src = image();
	let mut update = [0.; D];
	update[0] = 0.5;
	let c = Candidate::new(&src, &update, 1., 1., 1.).unwrap();
	assert_eq!(c.preview(&src, |s| Ok(factor(s)?.0[0])).unwrap(), 0.5);
	for panic in [false, true] {
		let err = c
			.preview(&src, |_| -> Result<()> {
				if panic {
					panic!("test unwind")
				}
				anyhow::bail!("test rejection")
			})
			.unwrap_err();
		assert!(err.to_string().contains("source restored"));
	}
	assert_eq!(src, image());
}
#[test]
fn contrast_invariant_to_shared_feature() {
	let mut h = vec![0_f32; D * 7];
	for j in 0..7 {
		h[D * j + j] = 1.;
	}
	let mut shifted = h.clone();
	for v in &mut shifted {
		*v += 2.;
	}
	let solve = |x: &[f32]| {
		let row = Sample { h: x, day: 0, y: 3 };
		let fit = fit::Fit::from_training(&[row], &[[0.; 7]]).unwrap();
		fit.propose(0.5, 0.2).unwrap().0
	};
	let a = solve(&h);
	let b = solve(&shifted);
	assert!(fit::norm(&a) <= 0.2 && a[3] > 0.);
	assert!(a.iter().zip(b).all(|(x, y)| (x - y).abs() < 1e-10));
}
#[test]
fn malformed_packet_rejected() {
	assert!(run(&[0; 100], false).is_err());
	let mut src = image();
	src[SOURCE - 4..].copy_from_slice(&0.0_f32.to_le_bytes());
	assert!(factor(&src).is_err());
}
