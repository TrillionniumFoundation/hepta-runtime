// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Format, exact-step and immutable-record boundaries; no model or native calls.
use super::*;
use std::io::Write;

fn gzip(text: &str) -> Vec<u8> {
	let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
	encoder.write_all(text.as_bytes()).unwrap();
	encoder.finish().unwrap()
}

fn document(q0: &str) -> String {
	let w1row = format!("[{}]", vec!["0.0"; 85].join(","));
	let w1 = format!("[{}]", vec![w1row; 48].join(","));
	let mut row = vec!["0.0"; 48];
	row[0] = q0;
	let row = format!("[{}]", row.join(","));
	let zero = format!("[{}]", vec!["0.0"; 48].join(","));
	format!(
		r#"{{"schema":"joint-policy-v1","public_dimensions":43,"head_dimensions":[85,48,4],"metadata":{{"fixture":true}},"network":{{"w1":{w1},"b1":{zero},"w2":[{row},{zero},{zero},{zero}],"b2":[0.0,0.0,0.0,0.125]}}}}"#
	)
}

fn model(q0: &str) -> codec::Model {
	codec::parse_model(&gzip(&document(q0))).unwrap()
}

#[test]
fn complete_projection_preserves_literal_f64_and_integer_zero_semantics() {
	let negative = model("-0.0");
	assert_eq!(negative.head.len(), 196);
	assert_eq!(negative.head[0], 1_u64 << 63);
	assert_eq!(negative.head[195], 0.125_f64.to_bits());
	assert_eq!(model("-0").head[0], 0);
	assert_eq!(model("5e-324").head[0], 1);
	assert_eq!(
		model("9007199254740992").head[0],
		9007199254740992_f64.to_bits()
	);
	for token in ["9007199254740993", "1e309", "true", "null", "\"0\""] {
		assert!(
			codec::parse_model(&gzip(&document(token))).is_err(),
			"{token}"
		);
	}
}

#[test]
fn gzip_requires_one_complete_member_and_recursive_unique_json() {
	let valid = gzip(&document("0.0"));
	let mut trailing = valid.clone();
	trailing.push(0);
	assert!(codec::parse_model(&trailing).is_err());
	let mut twice = valid.clone();
	twice.extend_from_slice(&valid);
	assert!(codec::parse_model(&twice).is_err());
	assert!(codec::parse_model(&valid[..valid.len() - 1]).is_err());
	let duplicate =
		document("0.0").replace("\"fixture\":true", "\"fixture\":true,\"fixture\":false");
	assert!(codec::parse_model(&gzip(&duplicate)).is_err());
	let extra = document("0.0").replace("\"b2\":[", "\"extra\":0,\"b2\":[");
	assert!(codec::parse_model(&gzip(&extra)).is_err());
	let wrong_shape = document("0.0").replace("\"b2\":[0.0,0.0,0.0,0.125]", "\"b2\":[0.0]");
	assert!(codec::parse_model(&gzip(&wrong_shape)).is_err());
	for (before, after) in [
		("joint-policy-v1", "wrong-schema"),
		("\"public_dimensions\":43", "\"public_dimensions\":42"),
		("[85,48,4]", "[85,48,5]"),
	] {
		assert!(codec::parse_model(&gzip(&document("0.0").replace(before, after))).is_err());
	}
}

#[test]
fn non_q_raw_tokens_and_belief_are_immutable_even_at_equal_numeric_value() {
	let base = model("0.0");
	let changed = model("0.5");
	let edits = codec::changed_q(&base, &changed).unwrap();
	assert_eq!(edits, vec![(0, 0, 0.5_f64.to_bits())]);
	let same_value = document("0.5").replace("\"w1\":[[0.0,", "\"w1\":[[0,");
	let changed_upstream = codec::parse_model(&gzip(&same_value)).unwrap();
	assert!(codec::changed_q(&base, &changed_upstream).is_err());
	let changed_belief = document("0.5").replace("0.125]", "0.25]");
	assert!(codec::changed_q(&base, &codec::parse_model(&gzip(&changed_belief)).unwrap()).is_err());
	let changed_meta = document("0.5").replace("\"fixture\":true", "\"fixture\":false");
	assert!(codec::changed_q(&base, &codec::parse_model(&gzip(&changed_meta)).unwrap()).is_err());
	assert!(codec::changed_q(&base, &base).is_err());
}

#[test]
fn exact_step_accepts_boundary_and_rejects_one_stricter_rational() {
	let a = model("0.0");
	let b = model("0.5");
	let exact = SquaredBudget {
		numerator_hex: "1".into(),
		denominator_hex: "4".into(),
	};
	let report = codec::exact_step(&a, &b, &exact).unwrap();
	assert!(report.within_budget);
	assert_eq!(report.grid_squared_denominator_power_of_two, 2148);
	assert!(!report.original_parent_radius4_recomputed);
	let small = SquaredBudget {
		denominator_hex: "5".into(),
		..exact.clone()
	};
	assert!(!codec::exact_step(&a, &b, &small).unwrap().within_budget);
	assert_eq!(codec::exact_step(&b, &a, &exact).unwrap(), report);
	let negative_zero = model("-0.0");
	let zero = SquaredBudget {
		numerator_hex: "0".into(),
		denominator_hex: "1".into(),
	};
	assert!(
		codec::exact_step(&a, &negative_zero, &zero)
			.unwrap()
			.within_budget
	);
	assert_eq!(codec::changed_q(&a, &negative_zero).unwrap().len(), 1);
}

#[test]
fn exact_budget_grammar_and_literal_native_domain_are_bounded() {
	let a = model("0.0");
	let b = model("0.5");
	for (n, d) in [("1", "0"), ("01", "1"), ("-1", "1"), ("A", "1")] {
		let budget = SquaredBudget {
			numerator_hex: n.into(),
			denominator_hex: d.into(),
		};
		assert!(codec::exact_step(&a, &b, &budget).is_err());
	}
	let too_long = SquaredBudget {
		numerator_hex: "f".repeat(2049),
		denominator_hex: "1".into(),
	};
	assert!(codec::exact_step(&a, &b, &too_long).is_err());
	assert!(codec::parse_model(&gzip(&document("1e151"))).is_err());
	assert!(codec::parse_model(&vec![0; codec::MAX_GZIP_BYTES + 1]).is_err());
}

#[test]
fn literal_patch_binds_all_nine_commitments_and_q_extent() {
	assert_eq!(codec::decode_hex("00ff", 2).unwrap(), vec![0, 255]);
	for token in ["", "0", "GG", "0F", "0000"] {
		assert!(codec::decode_hex(token, 1).is_err());
	}
	assert!(codec::decode_hex("00", codec::MAX_GZIP_BYTES + 1).is_err());
	assert!(codec::decode_hex(&"00".repeat(33), 32).is_err());
	assert_eq!(
		codec::decode_hex(&"ab".repeat(codec::HEAD_BYTES), codec::HEAD_BYTES).unwrap(),
		vec![0xab; codec::HEAD_BYTES]
	);
	let hashes: Vec<_> = (1_u8..=9).map(|x| format!("{x:02x}").repeat(32)).collect();
	let ids = || codec::Bindings {
		owner: &hashes[0],
		source_gzip: &hashes[1],
		target_gzip: &hashes[2],
		source_head: &hashes[3],
		target_head: &hashes[4],
		problem: &hashes[5],
		request: &hashes[6],
		protocol: &hashes[7],
		original_r3: &hashes[8],
	};
	let edits = vec![(0, 0, 0.5_f64.to_bits()), (146, 0, 1_f64.to_bits())];
	let (request, header) = codec::patch_request(&edits, 0, 0, ids()).unwrap();
	assert_eq!(header.len(), 384);
	assert_eq!(request.len(), 448);
	assert_eq!(&header[..8], b"HQ64PT01");
	for (offset, i) in [
		(64, 0),
		(96, 1),
		(128, 2),
		(160, 3),
		(192, 4),
		(224, 5),
		(288, 6),
		(320, 7),
		(352, 8),
	] {
		assert_eq!(&header[offset..offset + 32], &vec![(i + 1) as u8; 32]);
	}
	assert!(codec::patch_request(&[(147, 0, 1)], 0, 0, ids()).is_err());
	assert!(codec::patch_request(&[(0, 0, 1), (0, 0, 2)], 0, 0, ids()).is_err());
	assert!(codec::patch_request(&edits, u64::MAX, 1, ids()).is_err());
	assert!(codec::patch_request(&edits, 0, 2, ids()).is_err());
}

#[tokio::test]
async fn shared_journal_keeps_original_bytes_and_rejects_changed_request() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let store = store_root(&state).await.unwrap();
	let key = "ab".repeat(32);
	let journal = cohort::journal_directory(&state, &key).await.unwrap();
	assert!(put_json(
		&journal,
		"oversized.json",
		&json!({"value":"x".repeat(MAX_MANIFEST_BYTES as usize)})
	)
	.await
	.is_err());
	assert!(read_record(&journal, "oversized.json")
		.await
		.unwrap()
		.is_none());
	put_json(&journal, "request.json", &json!({"request":1}))
		.await
		.unwrap();
	put_json(&journal, "request.json", &json!({"request":1}))
		.await
		.unwrap();
	assert!(put_json(&journal, "request.json", &json!({"request":2}))
		.await
		.is_err());
	assert_eq!(
		read_record(&journal, "request.json")
			.await
			.unwrap()
			.unwrap(),
		b"{\"request\":1}"
	);
	let bad_stage = store.join(".pending-bad-format");
	assert!(
		cohort::reset_stage(&bad_stage, b"{}", &store, 100, "other.bin")
			.await
			.is_err()
	);
	assert!(!tokio::fs::try_exists(&bad_stage).await.unwrap());
}

#[tokio::test]
async fn snapshot_checks_full_gzip_before_parse_and_retains_original_capture() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	store_root(&state).await.unwrap();
	let journal = cohort::journal_directory(&state, &"cd".repeat(32))
		.await
		.unwrap();
	let path = temp.path().join("source.gz");
	let valid = gzip(&document("0.0"));
	tokio::fs::write(&path, &valid).await.unwrap();
	assert!(snapshot(
		&journal,
		"bad.json",
		&path,
		&[temp.path().to_owned()],
		&"00".repeat(32),
		None
	)
	.await
	.is_err());
	assert!(read_record(&journal, "bad.json").await.unwrap().is_none());
	let actual = snapshot(
		&journal,
		"source.json",
		&path,
		&[temp.path().to_owned()],
		&digest(&valid),
		None,
	)
	.await
	.unwrap();
	tokio::fs::write(&path, b"changed external file")
		.await
		.unwrap();
	let retained = snapshot(
		&journal,
		"source.json",
		&path,
		&[temp.path().to_owned()],
		&digest(&valid),
		None,
	)
	.await
	.unwrap();
	assert_eq!(actual, valid);
	assert_eq!(retained, valid);
}

#[test]
fn passed_worker_needs_original_successful_supervisor_and_completed_process() {
	let protocol = "12".repeat(32);
	let worker = serde_json::to_vec(&json!({"execution_key":
		"wsp601614-quantized13452-native-policy-transfer-20261220-v1"}))
	.unwrap();
	let owner = json!({"schema":"hepta.hia.quantized13452.launch-result.v1",
		"execution_key":"wsp601614-quantized13452-native-policy-transfer-20261220-v1",
		"protocol_sha256":protocol,"passed":true,"saved_policy_transfer_admitted":true,
		"unique_fork_started":1,"child_returncode":0,"raw_wait_status":0,
		"actual_observed_CPU_within_30s":true,"immutable_inputs_verified_after_terminal":true,
		"failure":null,"stop_reason":null,
		"worker_result":{"sha256":digest(&worker),"bytes":worker.len()},
		"worker_counters":{"native_call_intents":14,"native_calls_returned":14}});
	let owner_raw = serde_json::to_vec(&owner).unwrap();
	let terminal = json!({"launch_result":owner,"terminal_mirror":{
		"schema":"hepta.quantized13452.persistent-terminal-mirror.v1","passed":true,
		"files":[{"path":"WORKER_RESULT.json","sha256":digest(&worker),"bytes":worker.len()},
			{"path":"LAUNCH_RESULT.json","sha256":digest(&owner_raw),"bytes":owner_raw.len()}]}});
	let mut execution = json!({"schema":"hepta.quantized13452.original-execution-tool-receipts.v1",
		"execution_key":"wsp601614-quantized13452-native-policy-transfer-20261220-v1",
		"terminal":{"exit_code":0,"output":serde_json::to_string(&terminal).unwrap()},
		"new_scientific_runs_during_retention":0});
	assert!(check_terminal_chain(
		&worker,
		&owner_raw,
		&serde_json::to_vec(&execution).unwrap(),
		&protocol
	)
	.is_ok());
	execution["terminal"]["exit_code"] = 1.into();
	assert!(check_terminal_chain(
		&worker,
		&owner_raw,
		&serde_json::to_vec(&execution).unwrap(),
		&protocol
	)
	.is_err());
	execution["terminal"]["exit_code"] = 0.into();
	execution["terminal"]["session_id"] = 99.into();
	assert!(check_terminal_chain(
		&worker,
		&owner_raw,
		&serde_json::to_vec(&execution).unwrap(),
		&protocol
	)
	.is_err());
	let mut bad_owner = owner;
	bad_owner["immutable_inputs_verified_after_terminal"] = false.into();
	assert!(check_terminal_chain(
		&worker,
		&serde_json::to_vec(&bad_owner).unwrap(),
		&serde_json::to_vec(&execution).unwrap(),
		&protocol
	)
	.is_err());
}
