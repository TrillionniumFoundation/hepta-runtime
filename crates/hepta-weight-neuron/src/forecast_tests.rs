// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic source contracts; real 935-row parity has a separate bound receipt.
use super::*;

fn signed(mut value: Value) -> Result<Vec<u8>> {
	value["profile_id"] = json!("");
	let bytes = serde_json::to_vec(&value)?;
	let fields: BTreeMap<String, Box<RawValue>> = serde_json::from_slice(&bytes)?;
	value["profile_id"] = json!(digest(
		canonical_fields(&fields, Some("profile_id"))?.as_bytes()
	));
	Ok(serde_json::to_vec(&value)?)
}
fn fixture(weight: f64) -> Result<(Vec<u8>, Vec<u8>, String)> {
	let source = "a".repeat(64);
	let counts = [2_u64, 2, 2, 4, 2, 2, 2];
	let prior = counts.map(|x| (x + 1) as f64 / 23.);
	let mean = [1. / 7.; 7];
	let ids = (0..16).map(|i| format!("{i:064x}")).collect::<Vec<_>>();
	let targets = counts
		.iter()
		.enumerate()
		.flat_map(|(k, &n)| std::iter::repeat_n(k, n as usize))
		.collect::<Vec<_>>();
	let receipts = ids
		.iter()
		.zip(&targets)
		.map(|(id, target)| json!({"training_row_id":id,"target_class":target,"raw_probs":mean}))
		.collect::<Vec<_>>();
	let raw = ids
		.iter()
		.map(|id| json!({"row_id":id,"raw_probs":mean}))
		.collect::<Vec<_>>();
	let profile = signed(
		json!({"schema":SCHEMA,"output_profile":OUTPUT,"fit_spec":expected_spec(false),
		"parent_id":"b".repeat(64),"adapter_sha256":source,"training_cutoff_ms":123,"training_rows":16,
		"training_row_ids_digest":digest(&serde_json::to_vec(&ids)?),"price_baseline_profile_id":"c".repeat(64),
		"raw_probability_receipt_digest":digest(&serde_json::to_vec(&raw)?),"real_target_class_counts":counts,
		"train_prior_probs":prior,"mean_training_raw_probs":mean,"model_weight":weight,
		"model_weight_max":maximum_weight(&prior,&mean)?,"quadratic_numerator":weight,"quadratic_denominator":1.,
		"raw_logits_scope":CHILD,"calibration_is_train_only":true,"future_value_proven":false,
		"additional_independent_training_rows":0,"model_or_trading_authority":false}),
	)?;
	let value: Value = serde_json::from_slice(&profile)?;
	let metadata = serde_json::to_vec(
		&json!({"price_output_profile":OUTPUT,"trained_until_ms":123,
		"price_calibration":value,"final_price_raw_forward_receipts":receipts}),
	)?;
	Ok((profile, metadata, source))
}

#[test]
fn frozen_profile_binds_source_rows_and_refuses_stale_edits() -> Result<()> {
	let (bytes, metadata, source) = fixture(0.5)?;
	let p = V3Profile::parse(&bytes, &source)?;
	let binding = p.bind_metadata(&metadata)?;
	assert_eq!(binding["training_rows"], 16);
	assert_eq!(binding["source_receipt_identity_verified"], true);
	assert_eq!(binding["production_eligible"], false);
	let q = p.apply([0.125, 0.125, 0.125, 0.25, 0.125, 0.125, 0.125], &source)?;
	assert!((python_sum(q) - 1.).abs() < 1e-15);
	assert!(p.apply([1. / 7.; 7], &"d".repeat(64)).is_err());
	assert!(V3Profile::parse(&bytes, &"d".repeat(64)).is_err());
	assert!(p.apply([0.; 7], &source).is_err());
	Ok(())
}
#[test]
fn profile_validation_keeps_original_schema_and_population() -> Result<()> {
	let (bytes, metadata, source) = fixture(0.5)?;
	let original: Value = serde_json::from_slice(&bytes)?;
	for (key, replacement) in [
		("training_rows", json!(33)),
		("model_weight", json!(1.)),
		("model_or_trading_authority", json!(true)),
		("raw_logits_scope", json!("RESEARCH_B200")),
	] {
		let mut changed = original.clone();
		changed[key] = replacement;
		assert!(V3Profile::parse(&signed(changed)?, &source).is_err());
	}
	let p = V3Profile::parse(&bytes, &source)?;
	let mut changed: Value = serde_json::from_slice(&metadata)?;
	changed["final_price_raw_forward_receipts"][0]["target_class"] = json!(6);
	assert!(p.bind_metadata(&serde_json::to_vec(&changed)?).is_err());
	let mut changed: Value = serde_json::from_slice(&metadata)?;
	changed["trained_until_ms"] = json!(124);
	assert!(p.bind_metadata(&serde_json::to_vec(&changed)?).is_err());
	Ok(())
}
#[test]
fn zero_weight_preserves_exact_prior_and_sum_order_is_declared() -> Result<()> {
	let (bytes, _, source) = fixture(0.)?;
	let p = V3Profile::parse(&bytes, &source)?;
	assert_eq!(p.apply([1., 0., 0., 0., 0., 0., 0.], &source)?, p.prior);
	assert_eq!(python_sum([1e16, 1., -1e16]), 1.);
	assert!(softmax_f32([f64::INFINITY; 7]).is_err());
	Ok(())
}
#[test]
fn canonical_identity_retains_original_numeric_spelling() -> Result<()> {
	let raw = RawValue::from_string("{\"z\":1.0,\"a\":1e-08}".into())?;
	assert_eq!(canonical(&raw)?, "{\"a\":1e-08,\"z\":1.0}");
	let (bytes, _, source) = fixture(0.5)?;
	let mut changed: Value = serde_json::from_slice(&bytes)?;
	changed["mean_training_raw_probs"][0] = json!(0.);
	assert!(V3Profile::parse(&serde_json::to_vec(&changed)?, &source).is_err());
	Ok(())
}
