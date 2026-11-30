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
//! Public manufactured controls; no graph, checkpoint or model evaluation.
use super::*;
use serde_json::{json, Value};

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(30))
}
fn done(name: &str, work: &Work) {
	println!("AFFINE_RAY_CONTROL {}", json!({"name":name,"work":work}));
}
fn fixture() -> ([f64; 49], [f64; 49], [f64; 49]) {
	let mut h = [0.; 49];
	h[48] = 1.;
	(h, [0.; 49], [0.; 49])
}
fn decode(value: &Value) -> f64 {
	let text = value.as_str().unwrap();
	assert_eq!(text.len(), 16);
	let bytes = std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap());
	f64::from_le_bytes(bytes)
}

#[test]
fn python_fraction_golden_fields_and_intervals() {
	let reference: Value = serde_json::from_str(include_str!("../PUBLIC_REFERENCE.json")).unwrap();
	let mut w = work();
	for case in reference["cases"].as_array().unwrap() {
		let h = std::array::from_fn(|i| decode(&case["hidden"][i]));
		let p = std::array::from_fn(|i| decode(&case["parent"][i]));
		let q = std::array::from_fn(|i| decode(&case["endpoint"][i]));
		let envelope = build(&h, &p, &q, &mut w).unwrap();
		let actual = serde_json::to_value(&envelope).unwrap();
		for (key, expected) in case["fields"].as_object().unwrap() {
			assert_eq!(&actual[key], expected, "{}: {key}", case["name"]);
		}
		for query in case["queries"].as_array().unwrap() {
			let interval = envelope
				.interval(
					decode(&query["alpha_f64_le_hex"][0]),
					decode(&query["alpha_f64_le_hex"][1]),
					&mut w,
				)
				.unwrap();
			let actual = serde_json::to_value(interval).unwrap();
			assert_eq!(actual["exact_bounds"], query["exact_bounds"]);
			assert_eq!(actual["f64_bounds_le_hex"], query["f64_bounds_le_hex"]);
		}
	}
	assert_eq!(w.count("builds_completed"), 4);
	assert_eq!(w.count("intervals_completed"), 16);
	done("python_fraction_golden_fields_and_intervals", &w);
}

fn literal_score(h: &[f64; 49], weights: &[f64; 49]) -> f64 {
	let products: [f64; 49] = std::array::from_fn(|i| h[i] * weights[i]);
	let mut lanes = [0.; 8];
	lanes.copy_from_slice(&products[..8]);
	for chunk in products[8..48].chunks_exact(8) {
		for (lane, value) in lanes.iter_mut().zip(chunk) {
			*lane += value;
		}
	}
	let sum = ((lanes[0] + lanes[1]) + (lanes[2] + lanes[3]))
		+ ((lanes[4] + lanes[5]) + (lanes[6] + lanes[7]));
	0. + (sum + products[48])
}

#[test]
fn cancellation_is_not_monotone() {
	#[cfg(target_arch = "x86_64")]
	{
		let mut csr = 0_u32;
		unsafe {
			std::arch::asm!("stmxcsr [{p}]", p = in(reg) &mut csr, options(nostack, preserves_flags));
		}
		assert_eq!(
			csr & (0x6000 | 0x8000 | 0x0040),
			0,
			"RN-even and gradual profile"
		);
	}
	let (mut h, mut p, mut q) = fixture();
	h[0] = 1.;
	h[1] = 1.;
	p[0] = 1.;
	q[0] = 1.25;
	q[1] = -0.25;
	let mut w = work();
	let envelope = build(&h, &p, &q, &mut w).unwrap();
	assert_eq!(envelope.slope, Dyadic::zero());
	let interval = envelope.interval(0., 1., &mut w).unwrap();
	let [lo, hi] = interval.words();
	assert!(hi - lo < 1e-13);
	let u = 2_f64.powi(-53);
	let scores: [f64; 3] = [0., 3. * u, 5. * u].map(|alpha| {
		let mut weights = [0.; 49];
		// These power-of-two products are exact, so each sum is the required one RN.
		weights[0] = 1. + 0.25 * alpha;
		weights[1] = -0.25 * alpha;
		literal_score(&h, &weights)
	});
	assert_eq!(scores.map(f64::to_bits), [1., 1. - u, 1.].map(f64::to_bits));
	assert!(scores.iter().all(|x| lo <= *x && *x <= hi));
	done("cancellation_is_not_monotone", &w);
}

#[test]
fn directed_zero_subnormal_midpoint_and_extremes() {
	let mut w = work();
	for (value, expected) in [
		(pow2(-1075, &mut w).unwrap(), [0., f64::from_bits(1)]),
		(
			Dyadic::zero()
				.sub(&pow2(-1075, &mut w).unwrap(), &mut w)
				.unwrap(),
			[-f64::from_bits(1), -0.],
		),
		(
			pow2(0, &mut w)
				.unwrap()
				.add(&pow2(-53, &mut w).unwrap(), &mut w)
				.unwrap(),
			[1., 1_f64.next_up()],
		),
		(Dyadic::zero(), [0., 0.]),
		(
			Dyadic::from_f64(f64::MAX, &mut w).unwrap(),
			[f64::MAX, f64::MAX],
		),
		(
			Dyadic::from_f64(-f64::MAX, &mut w).unwrap(),
			[-f64::MAX, -f64::MAX],
		),
	] {
		assert_eq!(
			[
				enclosure::directed(&value, false, &mut w).unwrap(),
				enclosure::directed(&value, true, &mut w).unwrap()
			]
			.map(f64::to_bits),
			expected.map(f64::to_bits)
		);
	}
	let above = Dyadic::from_f64(f64::MAX, &mut w)
		.unwrap()
		.add(&pow2(970, &mut w).unwrap(), &mut w)
		.unwrap();
	assert!(enclosure::directed(&above, true, &mut w).is_err());
	done("directed_zero_subnormal_midpoint_and_extremes", &w);
}

#[test]
fn finite_domain_hidden_and_overflow_refusals() {
	let (mut h, mut p, q) = fixture();
	let mut w = work();
	h[48] = 0.;
	assert!(build(&h, &p, &q, &mut w).is_err());
	h[48] = 1.;
	h[0] = 1.01;
	assert!(build(&h, &p, &q, &mut w).is_err());
	h[0] = 0.;
	p[0] = f64::NAN;
	assert!(build(&h, &p, &q, &mut w).is_err());
	p[0] = f64::INFINITY;
	assert!(build(&h, &p, &q, &mut w).is_err());
	p[0] = 0.;
	let envelope = build(&h, &p, &q, &mut w).unwrap();
	for (lo, hi) in [(-0.01, 1.), (0., 1.01), (0.75, 0.25), (f64::NAN, 1.)] {
		assert!(envelope.interval(lo, hi, &mut w).is_err());
	}
	assert!(build(&[1.; 49], &[f64::MAX; 49], &q, &mut w).is_err());
	done("finite_domain_hidden_and_overflow_refusals", &w);
}

#[test]
fn conditional_box_cannot_become_unconditional_evidence() {
	let (h, p, q) = fixture();
	let mut w = work();
	let envelope = build(&h, &p, &q, &mut w).unwrap();
	let result = envelope
		.interval(0., 1., &mut w)
		.unwrap()
		.intersect_supplied_box([0., 0.], &mut w)
		.unwrap();
	let json = serde_json::to_value(result).unwrap();
	assert_eq!(json["supplied_box_validity_authenticated"], false);
	assert_eq!(json["source_or_pruning_authority"], false);
	assert!(envelope
		.interval(0., 1., &mut w)
		.unwrap()
		.intersect_supplied_box([1., 2.], &mut w)
		.is_err());
	assert!(envelope
		.interval(0., 1., &mut w)
		.unwrap()
		.intersect_supplied_box([f64::NAN, 1.], &mut w)
		.is_err());
	done("conditional_box_cannot_become_unconditional_evidence", &w);
}

#[test]
fn caps_and_deadline_cannot_return_partial_certificate() {
	let (h, p, q) = fixture();
	let mut w = work();
	w.lower_operation_limit(0).unwrap();
	assert!(build(&h, &p, &q, &mut w).is_err());
	assert_eq!(w.count("builds_completed"), 0);
	assert_eq!(w.count("exact_operations_attempted"), 1);
	assert!(w.lower_operation_limit(1).is_err());
	let mut expired = Work::new(Instant::now());
	assert!(build(&h, &p, &q, &mut expired).is_err());
	assert_eq!(expired.count("builds_completed"), 0);
	done("caps_and_deadline_cannot_return_partial_certificate", &w);
}

#[test]
fn identity_binds_signed_zero_and_all_input_streams() {
	let (mut h, mut p, mut q) = fixture();
	let mut w = work();
	let baseline = build(&h, &p, &q, &mut w).unwrap();
	p[0] = -0.;
	let changed = build(&h, &p, &q, &mut w).unwrap();
	assert_ne!(changed.input_sha256(), baseline.input_sha256());
	assert_eq!(changed.intercept, baseline.intercept);
	p[0] = 0.;
	q[0] = 1.;
	assert_ne!(
		build(&h, &p, &q, &mut w).unwrap().input_sha256(),
		baseline.input_sha256()
	);
	q[0] = 0.;
	h[0] = -0.;
	assert_ne!(
		build(&h, &p, &q, &mut w).unwrap().input_sha256(),
		baseline.input_sha256()
	);
	let evidence: Value =
		serde_json::from_slice(&baseline.canonical_evidence(&mut w).unwrap()).unwrap();
	assert_eq!(evidence["numerical_premises_authenticated"], false);
	assert_eq!(evidence["model_source_authenticated"], false);
	done("identity_binds_signed_zero_and_all_input_streams", &w);
}
