// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Literal shared-law, full-closure and immutable graph witness controls.

use super::*;
use serde_json::Value;

fn budget() -> Budget {
	Budget::new(INTERMEDIATE_BITS, MAX_WORK, Duration::from_secs(10))
}

fn fraction(numerator: i64, denominator: u64) -> Rational {
	let signed = if numerator < 0 {
		format!("-{:x}", numerator.unsigned_abs())
	} else {
		format!("{numerator:x}")
	};
	Rational::parse(
		&RationalHex {
			numerator_hex: signed,
			denominator_hex: format!("{denominator:x}"),
		},
		128,
		&mut budget(),
	)
	.unwrap()
}

fn band(lo: Rational, hi: Rational) -> Band {
	Band::new(lo, hi, &mut budget()).unwrap()
}

fn words_hex(values: &[f64]) -> String {
	values
		.iter()
		.flat_map(|x| x.to_le_bytes())
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn bytes_hex(values: &[u8]) -> String {
	values.iter().map(|b| format!("{b:02x}")).collect()
}

fn quarter_band(numerator: i64) -> Value {
	// All fixture values use quarters and are reduced independently here.
	let (n, d) = if numerator == 0 {
		(0, 1)
	} else if numerator % 4 == 0 {
		(numerator / 4, 1)
	} else if numerator % 2 == 0 {
		(numerator / 2, 2)
	} else {
		(numerator, 4)
	};
	let n = if n < 0 {
		format!("-{:x}", -n)
	} else {
		format!("{n:x}")
	};
	let value = json!({"numerator_hex":n,"denominator_hex":format!("{d:x}")});
	json!({"lo":value,"hi":value})
}

fn graph_pin(request: &Value) -> String {
	let mut digest = Sha256::new();
	digest.update(b"hepta.fit53.reference-law-full-state-graph.v1\0");
	for (index, row) in request["rows"].as_array().unwrap().iter().enumerate() {
		let key = hex_bytes(row["state_key_hex"].as_str().unwrap(), 8192).unwrap();
		digest.update((index as u64).to_le_bytes());
		digest.update((key.len() as u64).to_le_bytes());
		digest.update(key);
		digest.update(hex_bytes(row["endpoint_f64_le_hex"].as_str().unwrap(), 16).unwrap());
		for action in 1_u64..=3 {
			let selected: Vec<_> = row["branches"]
				.as_array()
				.unwrap()
				.iter()
				.filter(|x| x["action"] == action)
				.collect();
			digest.update(action.to_le_bytes());
			digest.update((selected.len() as u64).to_le_bytes());
			for edge in selected {
				digest.update(
					edge["next_native_state_index"]
						.as_u64()
						.unwrap()
						.to_le_bytes(),
				);
				digest.update(
					hex_bytes(edge["probability_f64_le_hex"].as_str().unwrap(), 16).unwrap(),
				);
				digest.update(hex_bytes(edge["fee_f64_le_hex"].as_str().unwrap(), 8).unwrap());
			}
		}
	}
	digest
		.finalize()
		.iter()
		.map(|b| format!("{b:02x}"))
		.collect()
}

fn fixture() -> Value {
	// Three decision states. WAIT at root costs 1/4. At state1, WAIT
	// costs 1/2 and READ costs zero; either reaches a certain SUBMIT1.
	// Only READ score changes, so all policy gains are exactly 1/2 or zero.
	let masks = [
		[true, true, false, false, true, true],
		[true, true, true, false, true, true],
		[true, false, false, false, true, true],
	];
	let scores = [
		[0., 2., 0., 0., -1., 1.],
		[0., 2., 1., 0., -1., 1.],
		[0., 0., 0., 0., -1., 1.],
	];
	let costs = [
		vec![0_u64],
		vec![0, SCALE / 4],
		vec![0, SCALE / 4, SCALE / 2, 3 * SCALE / 4],
	];
	let mut rows = Vec::new();
	for i in 0..3 {
		let state = format!("{{\"tick\":{i},\"terminal\":false}}").into_bytes();
		let branches = if i == 0 {
			json!([{"action":1,"next_native_state_index":1,"fee_f64_le_hex":words_hex(&[0.25]),"fee_q32":SCALE/4,"probability_f64_le_hex":words_hex(&[1.,1.])}])
		} else if i == 1 {
			json!([{"action":1,"next_native_state_index":2,"fee_f64_le_hex":words_hex(&[0.5]),"fee_q32":SCALE/2,"probability_f64_le_hex":words_hex(&[1.,1.])},
				{"action":2,"next_native_state_index":2,"fee_f64_le_hex":words_hex(&[0.]),"fee_q32":0,"probability_f64_le_hex":words_hex(&[1.,1.])}])
		} else {
			json!([])
		};
		let mut candidate = scores[i];
		if i == 1 {
			candidate[2] = 3.;
		}
		rows.push(json!({"native_state_index":i,"state_key_hex":bytes_hex(&state),"state_sha256":request_sha256(&state),
			"tick":i,"legal":masks[i],"baseline_scores_f64_le_hex":words_hex(&scores[i]),"candidate_scores_f64_le_hex":words_hex(&candidate),
			"baseline_action":if i == 2 {5} else {1},"candidate_action":if i == 0 {1} else if i == 1 {2} else {5},
			"endpoint_f64_le_hex":words_hex(&[1.,1.]),"branches":branches,"costs_q32":costs[i]}));
	}
	let mut expected = Vec::new();
	for (index, contexts) in costs.iter().enumerate() {
		for &c in contexts {
			let quarters = (c / (SCALE / 4)) as i64;
			let old = if index == 0 {
				1
			} else if index == 1 {
				2 - quarters
			} else {
				4 - quarters
			};
			let new = if index == 0 { 3 } else { 4 - quarters };
			let gain = if index < 2 { 2 } else { 0 };
			let coupled = if index == 1 {
				Value::Null
			} else {
				quarter_band(gain)
			};
			expected.push(json!({"native_state_index":index,"cost_q32":c,
				"baseline_value":quarter_band(old),"candidate_value":quarter_band(new),
				"direct_difference":quarter_band(gain),"coupled_difference":coupled,
				"one_step_advantage":quarter_band(if index==1 {2} else {0}),
				"performance_difference":quarter_band(gain),"delta_intersection":quarter_band(gain)}));
		}
	}
	let pin = "0".repeat(64);
	let mut request = json!({"schema":PROFILE,"law":"stored_normalized","world_id":"literal_three_state",
		"public_sha256":pin,"original_checkpoint_sha256":pin,"candidate_checkpoint_sha256":pin,
		"native_capture_sha256":pin,"legacy_graph_sha256":pin,"expected_witness_source_sha256":pin,
		"rows":rows,"expected_records":expected});
	request["legacy_graph_sha256"] = json!(graph_pin(&request));
	request
}

fn run(request: &Value) -> Result<Value> {
	let raw = serde_json::to_vec(request)?;
	serde_json::from_str(&verify(&raw, &request_sha256(&raw))?).map_err(Into::into)
}

#[test]
fn normalized_probability_boxes_and_exchange_certificate_match_literal_values() {
	let p = band(fraction(1, 4), fraction(3, 4));
	let got = expectation(
		&[p.clone(), p],
		&[Band::point(-1), Band::point(2)],
		&mut budget(),
	)
	.unwrap();
	assert_eq!(got, band(fraction(-1, 4), fraction(5, 4)));
	let single = expectation(
		&[band(fraction(1, 2), Rational::integer(1))],
		&[band(fraction(-3, 5), fraction(4, 5))],
		&mut budget(),
	)
	.unwrap();
	assert_eq!(single, band(fraction(-3, 5), fraction(4, 5)));
	let p = band(Rational::integer(0), Rational::integer(1));
	assert_eq!(
		expectation(
			&[p.clone(), p.clone(), p],
			&[Band::point(2), Band::point(2), Band::point(2)],
			&mut budget()
		)
		.unwrap(),
		Band::point(2)
	);
}

#[test]
fn infeasible_probability_boxes_do_not_become_independent_product_sums() {
	for p in [
		band(fraction(3, 4), Rational::integer(1)),
		band(Rational::integer(0), fraction(1, 4)),
	] {
		assert!(expectation(
			&[p.clone(), p],
			&[Band::point(0), Band::point(0)],
			&mut budget()
		)
		.is_err());
	}
	assert!(expectation(&[], &[], &mut budget()).is_err());
}

#[test]
fn stop_and_both_submission_channels_include_clipping_and_cost_shift() {
	let p = band(fraction(1, 4), fraction(3, 4));
	assert_eq!(
		terminal_value(5, SCALE / 2, &p, &mut budget()).unwrap(),
		band(fraction(-5, 8), fraction(1, 8))
	);
	assert_eq!(
		terminal_value(4, SCALE / 2, &p, &mut budget()).unwrap(),
		band(fraction(-5, 8), fraction(1, 8))
	);
	assert_eq!(
		terminal_value(0, SCALE / 2, &p, &mut budget()).unwrap(),
		band(fraction(-1, 2), fraction(-1, 2))
	);
	assert_eq!(
		terminal_value(0, 3 * SCALE / 2, &p, &mut budget()).unwrap(),
		Band::point(-1)
	);
	for action in [0, 4, 5] {
		assert_eq!(
			terminal_value(action, 2 * SCALE, &p, &mut budget()).unwrap(),
			Band::point(-1)
		);
	}
	assert_eq!(
		terminal_difference(5, 4, 0, &p, &mut budget()).unwrap(),
		band(Rational::integer(-1), Rational::integer(1))
	);
}

#[test]
fn shared_expression_cancellation_does_not_subtract_uncertain_lower_bounds() {
	let uncertain = band(fraction(-1, 3), fraction(1, 3));
	let p = band(Rational::integer(0), Rational::integer(1));
	assert_eq!(
		advantage(1, 1, 0, &p, &uncertain, &uncertain, &mut budget()).unwrap(),
		Band::point(0)
	);
	assert!(advantage(1, 1, 0, &p, &uncertain, &Band::point(0), &mut budget()).is_err());
	assert!(Band::point(0)
		.intersect(&Band::point(1), &mut budget())
		.is_err());
}

#[test]
fn q32_rounding_is_ties_to_even_and_rejects_negative_or_excess_fees() {
	for (word, expected) in [
		(0x3de0_0000_0000_0000_u64, 0),
		(0x3df8_0000_0000_0000, 2),
		(1, 0),
		(0x3ff0_0000_0000_0000, SCALE),
		(1_u64 << 63, 0),
	] {
		assert_eq!(
			q32(&bytes_hex(&word.to_le_bytes()), &mut budget()).unwrap(),
			expected
		);
	}
	for fee in [-0.1, 1.1, f64::INFINITY, f64::NAN] {
		assert!(q32(&words_hex(&[fee]), &mut budget()).is_err());
	}
}

#[test]
fn full_three_state_witness_has_seven_contexts_and_propagates_unchanged_wait_gain() {
	let result = run(&fixture()).unwrap();
	assert_eq!(result["all_origin_cost_contexts"], 7);
	assert_eq!(result["all_exact_context_witnesses_reproduced"], true);
	assert_eq!(result["all_context_noninferiority"], true);
	assert_eq!(result["candidate_in_all_sufficient_safe_sets"], true);
	assert_eq!(result["root_gain"], quarter_band(2));
	assert_eq!(result["strictly_positive_contexts"], 3);
	assert_eq!(result["exact_zero_contexts"], 4);
	for field in [
		"source_authenticated",
		"graph_rebuilt_by_current_semantic_kernel",
		"native_encoder_and_head_execution_verified",
		"admitted",
		"production_eligible",
	] {
		assert_eq!(result[field], false);
	}
}

#[test]
fn false_exact_witness_is_reported_without_changing_computed_policy_quality() {
	let mut request = fixture();
	request["expected_records"][0]["delta_intersection"] = quarter_band(0);
	let result = run(&request).unwrap();
	assert_eq!(result["exact_witness_mismatches"], 1);
	assert_eq!(result["all_exact_context_witnesses_reproduced"], false);
	assert_eq!(result["root_gain"], quarter_band(2));
	assert_eq!(result["all_context_noninferiority"], true);
}

#[test]
fn valid_but_harmful_policy_is_reported_without_arithmetic_rejection() {
	let mut request = fixture();
	request["rows"][1]["branches"][1]["fee_f64_le_hex"] = json!(words_hex(&[1.]));
	request["rows"][1]["branches"][1]["fee_q32"] = json!(SCALE);
	request["rows"][2]["costs_q32"] = json!([0, SCALE / 2, 3 * SCALE / 4, SCALE, 5 * SCALE / 4]);
	for row in request["expected_records"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.take(3)
	{
		let state = row["native_state_index"].as_u64().unwrap();
		let cost = row["cost_q32"].as_u64().unwrap();
		row["candidate_value"] = quarter_band(if state == 0 {
			-1
		} else {
			-((cost / (SCALE / 4)) as i64)
		});
		for field in [
			"direct_difference",
			"performance_difference",
			"delta_intersection",
		] {
			row[field] = quarter_band(-2);
		}
		if state == 0 {
			row["coupled_difference"] = quarter_band(-2);
		} else {
			row["one_step_advantage"] = quarter_band(-2);
		}
	}
	// Raising READ from zero to one removes state2 cost 1/4. All-origin
	// roots still contribute zero; the two state1 costs yield 1/2, 3/4, 1, 5/4.
	request["expected_records"]
		.as_array_mut()
		.unwrap()
		.retain(|row| !(row["native_state_index"] == 2 && row["cost_q32"] == SCALE / 4));
	for quarters in [4_u64, 5] {
		request["expected_records"].as_array_mut().unwrap().push(json!({
			"native_state_index":2,"cost_q32":quarters*SCALE/4,
			"baseline_value":quarter_band(4-quarters as i64),"candidate_value":quarter_band(4-quarters as i64),
			"direct_difference":quarter_band(0),"coupled_difference":quarter_band(0),
			"one_step_advantage":quarter_band(0),"performance_difference":quarter_band(0),"delta_intersection":quarter_band(0)}));
	}
	request["legacy_graph_sha256"] = json!(graph_pin(&request));
	let result = run(&request).unwrap();
	assert_eq!(result["all_exact_context_witnesses_reproduced"], true);
	assert_eq!(result["all_context_noninferiority"], false);
	assert_eq!(result["candidate_in_all_sufficient_safe_sets"], false);
	assert_eq!(result["root_gain"], quarter_band(-2));
	assert_eq!(result["strictly_negative_contexts"], 3);
	assert_eq!(result["all_origin_cost_contexts"], 8);
	assert_eq!(result["legal_baseline_Q_records"], 29);
}

#[test]
fn omitted_or_extra_contexts_cannot_reduce_the_retention_test_domain() {
	let mut request = fixture();
	request["rows"][2]["costs_q32"]
		.as_array_mut()
		.unwrap()
		.pop();
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["rows"][1]["costs_q32"]
		.as_array_mut()
		.unwrap()
		.push(json!(SCALE));
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["expected_records"].as_array_mut().unwrap().pop();
	assert!(run(&request).is_err());
}

#[test]
fn graph_mutations_and_backward_edges_are_refused() {
	let mut request = fixture();
	request["rows"][0]["branches"][0]["fee_q32"] = json!(0);
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["rows"][0]["branches"][0]["fee_f64_le_hex"] = json!(words_hex(&[0.]));
	request["rows"][0]["branches"][0]["fee_q32"] = json!(0);
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["rows"][1]["branches"][0]["next_native_state_index"] = json!(0);
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["rows"][1]["branches"].as_array_mut().unwrap().pop();
	assert!(run(&request).is_err());
}

#[test]
fn protected_score_words_and_strict_ties_cannot_be_relabelled() {
	let mut request = fixture();
	request["rows"][1]["candidate_action"] = json!(1);
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["rows"][1]["candidate_scores_f64_le_hex"] =
		json!(words_hex(&[0., 2., 2., 0., -1., 1.]));
	assert!(run(&request).is_err());
	let mut request = fixture();
	request["rows"][0]["candidate_scores_f64_le_hex"] =
		json!(words_hex(&[-0., 2., 0., 0., -1., 1.]));
	assert!(run(&request).is_err());
}

#[test]
fn invalid_json_and_large_private_unknown_fields_have_bounded_errors() {
	let mut request = fixture();
	request["private-canary".repeat(10000)] = json!(1);
	let error = run(&request).unwrap_err().to_string();
	assert!(error.len() < 256 && !error.contains("private-canary"));
	let raw = serde_json::to_vec(&fixture()).unwrap();
	assert!(verify(&raw, &"f".repeat(64)).is_err());
}
