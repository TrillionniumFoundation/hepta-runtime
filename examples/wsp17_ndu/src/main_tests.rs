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

//! Native calculations compared against exhaustive subset checks.

use super::*;

#[test]
fn floor_decimal_without_binary_rounding() {
	for (s, q) in [
		("0", 0),
		("-0.0000000001", -1),
		("-1.00000000000001", -1000000001),
		("1.00000000001", 1000000000),
		("-0.2e-8", -2),
		("-0.0000000000000", 0),
		("1e-400", 0),
	] {
		let x = RawValue::from_string(s.to_string()).unwrap();
		assert_eq!(ticks(&x).unwrap(), q);
	}
	for text in ["null", "true", "1e9", "\"0.43\""] {
		let x = RawValue::from_string(text.to_string()).unwrap();
		assert!(ticks(&x).is_err());
	}
}

#[test]
fn zero_negative_and_positive_support() {
	let mut flat = [[0; 16]; 12];
	let mut all = vec![flat];
	for r in &mut flat {
		r[0] = 5;
		r[5] = 5;
	}
	all.push(flat);
	for r in &mut flat {
		r[15] = 1;
	}
	all.push(flat);
	flat[11][15] = -6;
	all.push(flat);
	let s = screen(&all).unwrap();
	assert_eq!(s.worst, [[0, 0], [0, 0], [1, 1], [1, -6]]);
	assert_eq!(s.pick, Some(2));
}

#[test]
fn rank_utility_then_cash() {
	let mut a = [[2; 16]; 12];
	let mut b = a;
	b[0] = [1; 16];
	let mut c = a;
	c[3] = [1; 16];
	a[0] = [3; 16];
	assert_eq!(screen(&[c, b, a, a]).unwrap().pick, Some(2));
}

#[test]
fn exhaustive_randomized_subset_agreement() {
	let mut seed = 170102_u64;
	let mut t = vec![[[0; 16]; 12]; 128];
	for v in t.iter_mut().flatten().flatten() {
		seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
		*v = ((seed >> 35) % 100000) as i64 - 30000;
	}
	assert!(screen(&t).is_ok());
	assert!(native(w17_ndu, &[1; 191], 54).is_err());
	assert!(native(w17_ndu, &[(1 << 52) + 1; 192], 54).is_err());
}

#[test]
fn expectation_does_not_promote_a_path() {
	let mut t = [[[0; 16]; 12]; 4];
	for (i, a) in t.iter_mut().enumerate().skip(1) {
		for r in a {
			r[i] = 1;
		}
	}
	let x = expectation(&t).unwrap();
	assert_eq!(x["worst_numerators"], json!([85, 85]));
	assert_eq!(x["ties_on_face"], 3);
	assert_eq!(screen(&t).unwrap().pick, None);
	t[2][1][2] = -1;
	assert!(expectation(&t).is_err());
}
