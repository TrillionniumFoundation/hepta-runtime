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
//! New public numerical and typed-boundary controls; no original model inputs.
use super::*;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

fn work() -> Work {
	Work::new(Instant::now() + Duration::from_secs(30))
}
fn decode(value: &Value) -> f64 {
	let text = value.as_str().unwrap();
	assert_eq!(text.len(), 16);
	let bytes = std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap());
	f64::from_le_bytes(bytes)
}
fn done(name: &str, work: &Work) {
	println!("JOINT_ALPHA_CONTROL {}", json!({"name":name,"work":work}));
}
fn manufactured(cells: [[f64; 3]; 6], work: &mut Work) -> [[Dyadic; 3]; 6] {
	cells.map(|row| row.map(|x| Dyadic::from_f64(x, work).unwrap()))
}
fn bands(cells: &[[Dyadic; 3]; 6]) -> [ScoreBand<'_>; 6] {
	std::array::from_fn(|i| ScoreBand {
		intercept: &cells[i][0],
		slope: &cells[i][1],
		error: &cells[i][2],
	})
}

#[test]
fn joint_public_dyadic_python_reference() {
	let reference: Value =
		serde_json::from_str(include_str!("../JOINT_PUBLIC_REFERENCE.json")).unwrap();
	let mut w = work();
	for case in reference["cases"].as_array().unwrap() {
		let hidden = std::array::from_fn(|i| decode(&case["hidden"][i]));
		let parent =
			std::array::from_fn(|i| std::array::from_fn(|j| decode(&case["parent"][i][j])));
		let endpoint =
			std::array::from_fn(|i| std::array::from_fn(|j| decode(&case["endpoint"][i][j])));
		let fixed = std::array::from_fn(|i| decode(&case["fixed_terminals"][i]));
		let legal = std::array::from_fn(|i| case["legal"][i].as_bool().unwrap());
		let state =
			StateEnvelopes::build(&hidden, &parent, &endpoint, fixed, legal, &mut w).unwrap();
		let actual = serde_json::to_value(&state).unwrap();
		for i in 0..3 {
			for key in ["intercept", "slope", "error"] {
				assert_eq!(
					actual["mutable_action_envelopes"][i][key],
					case["fields"][i][key]
				);
			}
		}
		for query in case["queries"].as_array().unwrap() {
			let domain = AlphaDomain::new(
				decode(&query["domain_f64_le_hex"][0]),
				decode(&query["domain_f64_le_hex"][1]),
			)
			.unwrap();
			let result = state
				.candidate_window(query["action"].as_u64().unwrap() as u8, &domain, &mut w)
				.unwrap();
			let value = result.window().map(|x| x.words().map(word_hex));
			assert_eq!(
				serde_json::to_value(value).unwrap(),
				query["window_f64_le_hex"],
				"{}",
				case["name"]
			);
		}
	}
	assert_eq!(w.count("joint_states_completed"), 5);
	assert_eq!(w.count("builds_completed"), 15);
	assert_eq!(w.count("joint_windows_completed"), 46);
	done("joint_public_dyadic_python_reference", &w);
}

#[test]
fn joint_dyadic_ties_and_empty_represented_domain() {
	let mut w = work();
	let domain = AlphaDomain::new(0., 1.).unwrap();
	let mut input = [[-10., 0., 0.]; 6];
	input[0] = [0., 0., 0.];
	input[1] = [-0.5, 1., 0.];
	let exact = manufactured(input, &mut w);
	let legal = [true, true, false, false, false, false];
	let a = necessary_window(&bands(&exact), legal, 0, &domain, &mut w)
		.unwrap()
		.0
		.unwrap();
	let b = necessary_window(&bands(&exact), legal, 1, &domain, &mut w)
		.unwrap()
		.0
		.unwrap();
	assert_eq!(a.words().map(f64::to_bits), [0., 0.5].map(f64::to_bits));
	assert_eq!(b.keys, [0.5_f64.to_bits() + 1, ONE_KEY]);
	let singleton = AlphaDomain::new(0.5, 0.5).unwrap();
	assert!(
		necessary_window(&bands(&exact), legal, 1, &singleton, &mut w)
			.unwrap()
			.0
			.is_none()
	);
	input[0] = [0., -1., 0.];
	input[1] = [-f64::from_bits(1), 1., 0.];
	input[2] = [0., 0., 0.];
	let exact = manufactured(input, &mut w);
	let tiny = AlphaDomain::new(0., f64::from_bits(1)).unwrap();
	assert!(necessary_window(
		&bands(&exact),
		[true, true, true, false, false, false],
		2,
		&tiny,
		&mut w
	)
	.unwrap()
	.0
	.is_none());
	input[0] = [-0.375, 1., 0.];
	input[1] = [0.625, -1., 0.];
	let exact = manufactured(input, &mut w);
	assert!(necessary_window(
		&bands(&exact),
		[true, true, true, false, false, false],
		2,
		&domain,
		&mut w
	)
	.unwrap()
	.0
	.is_none());
	assert_eq!(AlphaDomain::new(-0., 0.).unwrap().keys, [0, 0]);
	done("joint_dyadic_ties_and_empty_represented_domain", &w);
}

#[test]
fn joint_adversarial_errors_retain_every_actual_winner() {
	let mut w = work();
	let exact = manufactured(
		[
			[0., 0.25, 0.0625],
			[0.25, -0.5, 0.03125],
			[-0.125, 0.5, 0.015625],
			[-10., 0., 0.],
			[-10., 0., 0.],
			[-10., 0., 0.],
		],
		&mut w,
	);
	let legal = [true, true, true, false, false, false];
	let domain = AlphaDomain::new(0., 1.).unwrap();
	let windows: [AlphaDomain; 3] = std::array::from_fn(|i| {
		necessary_window(&bands(&exact), legal, i as u8, &domain, &mut w)
			.unwrap()
			.0
			.unwrap()
	});
	for i in 0..=32 {
		let value = i as f64 / 32.;
		let alpha = Dyadic::from_f64(value, &mut w).unwrap();
		for signs in 0..8 {
			let values: [Dyadic; 3] = std::array::from_fn(|j| {
				let nominal = exact[j][0]
					.add(&exact[j][1].mul(&alpha, &mut w).unwrap(), &mut w)
					.unwrap();
				if signs & (1 << j) != 0 {
					nominal.add(&exact[j][2], &mut w).unwrap()
				} else {
					nominal.sub(&exact[j][2], &mut w).unwrap()
				}
			});
			let mut winner = 0;
			for j in 1..3 {
				if values[j].cmp(&values[winner], &mut w).unwrap().is_gt() {
					winner = j;
				}
			}
			assert!(windows[winner].contains(value));
		}
	}
	done("joint_adversarial_errors_retain_every_actual_winner", &w);
}

#[test]
fn joint_typed_identity_and_fail_closed_boundaries() {
	let mut w = work();
	let mut hidden = [0.; 49];
	hidden[48] = 1.;
	let rows = [[0.; 49]; 3];
	let legal = [true, true, false, false, true, true];
	let state = StateEnvelopes::build(&hidden, &rows, &rows, [-0., 0., 0.], legal, &mut w).unwrap();
	let other = StateEnvelopes::build(&hidden, &rows, &rows, [0.; 3], legal, &mut w).unwrap();
	assert_ne!(state.input_f64_le_sha256, other.input_f64_le_sha256);
	let domain = AlphaDomain::new(0., 1.).unwrap();
	let result = state.candidate_window(1, &domain, &mut w).unwrap();
	// Actual all-zero scores select action0. Positive error still permits action1.
	assert!(
		result.window().is_some(),
		"nonempty does not certify actual reachability"
	);
	let record = serde_json::to_value(&result).unwrap();
	assert_eq!(record["source_or_pruning_authority"], false);
	assert_eq!(record["numerical_premises_authenticated"], false);
	assert_eq!(
		record["state_model_and_terminal_sources_authenticated"],
		false
	);
	assert!(state.candidate_window(2, &domain, &mut w).is_err());
	assert!(state.candidate_window(6, &domain, &mut w).is_err());
	assert!(StateEnvelopes::build(&hidden, &rows, &rows, [0.; 3], [false; 6], &mut w).is_err());
	assert!(
		StateEnvelopes::build(&hidden, &rows, &rows, [f64::NAN, 0., 0.], legal, &mut w).is_err()
	);
	for pair in [[-0.1, 1.], [0., 1.1], [0.75, 0.25], [f64::NAN, 1.]] {
		assert!(AlphaDomain::new(pair[0], pair[1]).is_err());
	}
	let mut bad = [[0., 0., 0.]; 6];
	bad[0][2] = -1.;
	let bad = manufactured(bad, &mut w);
	assert!(necessary_window(&bands(&bad), legal, 0, &domain, &mut w).is_err());
	let mut limited = work();
	limited.lower_operation_limit(0).unwrap();
	assert!(state.candidate_window(0, &domain, &mut limited).is_err());
	assert_eq!(limited.count("joint_windows_completed"), 0);
	let mut expired = Work::new(Instant::now() - Duration::from_secs(1));
	assert!(state.candidate_window(0, &domain, &mut expired).is_err());
	assert_eq!(expired.count("joint_windows_completed"), 0);
	done("joint_typed_identity_and_fail_closed_boundaries", &w);
}
