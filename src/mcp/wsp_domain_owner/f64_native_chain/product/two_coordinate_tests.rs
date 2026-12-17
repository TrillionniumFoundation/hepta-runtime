// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Synthetic boundary controls only. No original model inputs, Actor, DP,
//! optimizer, native calls, remote process or production profile is used.
use super::{artifact, packet, two_coordinate_native as local, two_coordinate_rational as exact};
use anyhow::Result;
use serde_json::{json, Value};
use std::io::Write;
fn model(weight: f64, bias: f64) -> Value {
	let mut v = json!({"schema":"joint-policy-v1","family":"renewal","head_dimensions":[85,48,4],
		"public_dimensions":43,"metadata":{"integer":9007199254740992u64},
		"network":{"w1":vec![vec![0.0;85];48],"b1":vec![0.0;48],
			"w2":vec![vec![0.0;48];4],"b2":[0.0,0.0,bias,0.0]}});
	v["network"]["w2"][2][15] = json!(weight);
	v
}
fn snap(v: &Value) -> artifact::Snapshot {
	let canonical = serde_json::to_vec(v).unwrap();
	let mut head = Vec::new();
	for i in 0..4 {
		for j in 0..48 {
			head.extend(v["network"]["w2"][i][j].as_f64().unwrap().to_le_bytes());
		}
		head.extend(v["network"]["b2"][i].as_f64().unwrap().to_le_bytes());
	}
	let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
	gz.write_all(&canonical).unwrap();
	let raw = gz.finish().unwrap();
	let pins = artifact::Triplet {
		artifact: artifact::Pin::of(&raw),
		canonical: artifact::Pin::of(&canonical),
		payload: artifact::Pin::of(&head),
	};
	artifact::Snapshot::from_bytes(raw, canonical, &pins).unwrap()
}
fn pair() -> artifact::Pair {
	artifact::Pair::new_two_coordinate(snap(&model(0.0, 0.0)), snap(&model(0.25, 0.125))).unwrap()
}
fn constants() -> Value {
	json!({"schema":"wsp-two-coordinate-q60-exact-constants.v1","constants":{
		"OLD_W_WORD":"0","OLD_B_WORD":"0","Q60_ONE":(1u64<<60).to_string(),
		"Q120_ONE_HIGH":(1u64<<56).to_string(),"HEAD_BYTES":"1568",
		"CONTEXT_MAGIC":u64::from_le_bytes(*b"WSPQ60V1").to_string(),
		"RECEIPT_MAGIC":u64::from_le_bytes(*b"WSPQ60OK").to_string(),
		"H_I_WORD":1.0f64.to_bits().to_string(),"H_O_WORD":(-1.0f64).to_bits().to_string(),
		"TAU_I_LOW":"0","TAU_I_HIGH":(1u64<<53).to_string(),
		"TAU_O_LOW":"0","TAU_O_HIGH":(1u64<<52).to_string()},
		"thresholds_exact":{"I":{"numerator":"1","denominator_power_of_two":3},
			"O":{"numerator":"1","denominator_power_of_two":4}}})
}
#[test]
fn exact_two_coordinate_support_and_inverse() {
	let p = pair();
	assert_eq!(p.changed, vec![113, 146]);
	assert_eq!(p.forward.len(), 48);
	assert_eq!(p.inverse.len(), 48);
	for at in [0, 24] {
		assert_eq!(&p.forward[at..at + 8], &p.inverse[at..at + 8]);
		assert_eq!(&p.forward[at + 8..at + 16], &p.inverse[at + 16..at + 24]);
		assert_eq!(&p.forward[at + 16..at + 24], &p.inverse[at + 8..at + 16]);
	}
	for i in 0..196 {
		if ![113, 146].contains(&i) {
			assert_eq!(
				&p.parent.payload[i * 8..i * 8 + 8],
				&p.candidate.payload[i * 8..i * 8 + 8]
			);
		}
	}
}
#[test]
fn legacy_bias_profile_does_not_accept_weight113() {
	assert!(artifact::Pair::new(
		snap(&model(0.0, 0.0)),
		snap(&model(0.25, 0.125)),
		&[113, 146]
	)
	.is_err());
}
#[test]
fn both_named_words_must_change() {
	for (w, b) in [(0.0, 0.0), (0.25, 0.0), (0.0, 0.125)] {
		assert!(
			artifact::Pair::new_two_coordinate(snap(&model(0.0, 0.0)), snap(&model(w, b))).is_err()
		);
	}
}
#[test]
fn protected_full_model_content_rejected() {
	for case in 0..7 {
		let mut candidate = model(0.25, 0.125);
		match case {
			0 => candidate["network"]["w1"][0][0] = json!(0.1),
			1 => candidate["network"]["b1"][0] = json!(0.1),
			2 => candidate["network"]["w2"][3][0] = json!(0.1),
			3 => candidate["network"]["b2"][3] = json!(0.1),
			4 => candidate["network"]["w2"][2][14] = json!(0.1),
			5 => candidate["network"]["b2"][1] = json!(0.1),
			_ => candidate["metadata"]["integer"] = json!(9007199254740993u64),
		}
		assert!(
			artifact::Pair::new_two_coordinate(snap(&model(0.0, 0.0)), snap(&candidate)).is_err(),
			"case{case}"
		);
	}
}
#[test]
fn inverse_requires_original_entire_gzip_not_just196() {
	let p = pair();
	let mut fresh = snap(&model(0.0, 0.0));
	p.restored(&p.parent.payload, &fresh).unwrap();
	fresh.raw.push(0);
	assert!(p.restored(&p.parent.payload, &fresh).is_err());
}
#[test]
fn exact_q60_signed_zero_and_endpoints() {
	assert_eq!(local::q60(0).unwrap(), 0);
	assert_eq!(local::q60(1u64 << 63).unwrap(), 0);
	assert_eq!(local::q60(1.0f64.to_bits()).unwrap(), 1i128 << 60);
	assert_eq!(local::q60((-1.0f64).to_bits()).unwrap(), -(1i128 << 60));
	assert_eq!(local::q60((2.0f64.powi(-60)).to_bits()).unwrap(), 1);
}
#[test]
fn q60_refuses_fractional_loss_nonfinite_and_subnormal() {
	for word in [
		1u64,
		0x000fffffffffffff,
		0x7ff0000000000000,
		0xfff0000000000000,
		0x7ff8000000000000,
		1.5f64.to_bits(),
		(2.0f64.powi(-61)).to_bits(),
	] {
		assert!(local::q60(word).is_err(), "{word:016x}");
	}
}
#[test]
fn exact_q120_receipt_binds_two_words_and_protected_scope() {
	let p = pair();
	let (frame, context, receipt) = local::expected(&p, &constants()).unwrap();
	assert_eq!(
		(frame.len(), context.len(), receipt.len()),
		(3136, 128, 256)
	);
	assert_eq!(&frame[..1568], &p.parent.payload);
	assert_eq!(&frame[1568..], &p.candidate.payload);
	let word = |i: usize| u64::from_le_bytes(receipt[i * 8..i * 8 + 8].try_into().unwrap());
	assert_eq!(
		[word(22), word(23), word(24), word(25), word(26)],
		[15, 113, 146, 196, 60]
	);
	assert_eq!([word(30), word(31)], [0, 0]); // no global quality from local receipt
}
#[test]
fn strict_equalities_and_radius_cannot_be_rounded_to_pass() {
	let mut ci = constants();
	ci["constants"]["H_I_WORD"] = json!((-1.0f64).to_bits().to_string());
	assert!(local::expected(&pair(), &ci).is_err()); // D_I = threshold exactly
	let mut co = constants();
	co["thresholds_exact"]["O"]["denominator_power_of_two"] = json!(3);
	co["constants"]["TAU_O_HIGH"] = json!((1u64 << 53).to_string());
	assert!(local::expected(&pair(), &co).is_err()); // D_O = threshold exactly
	let p =
		artifact::Pair::new_two_coordinate(snap(&model(0.0, 0.0)), snap(&model(1.0, 0.5))).unwrap();
	assert!(local::expected(&p, &constants()).is_err()); // norm squared = 5/4
}
#[test]
fn signed_zero_physical_change_is_not_nonempty_math_edit() {
	let p = artifact::Pair::new_two_coordinate(snap(&model(0.0, 0.0)), snap(&model(-0.0, -0.0)))
		.unwrap();
	assert!(local::expected(&p, &constants()).is_err());
}
fn packet_fixture() -> (packet::LocalExpected, Value) {
	let (input0, input1, target) = local::expected(&pair(), &constants()).unwrap();
	let e = packet::LocalExpected {
		image_sha256: "11".repeat(32),
		protocol_sha256: "22".repeat(32),
		spec_sha256: "33".repeat(32),
		input0,
		input1,
		target,
	};
	let v = json!({"schema":"hepta-wsp-two-coordinate-admission-return-v1",
		"qualified_image_sha256":e.image_sha256,"protocol_sha256":e.protocol_sha256,
		"entry":"wspq60_f17","native_calls":"1","input0_sha256":artifact::sha(&e.input0),
		"input1_sha256":artifact::sha(&e.input1),"input0_after_sha256":artifact::sha(&e.input0),
		"input1_after_sha256":artifact::sha(&e.input1),"full_u64_return":"256",
		"output_hex":artifact::hex(&e.target),"output_sha256":artifact::sha(&e.target),
		"call_spec_sha256":e.spec_sha256});
	(e, v)
}
#[test]
fn full_width_refusal_and_zero_native_calls_never_mint_success() {
	let (e, mut v) = packet_fixture();
	let raw = serde_json::to_vec(&v).unwrap();
	assert_eq!(packet::analyse_local(&raw, b"", &e).unwrap().status, 256);
	v["native_calls"] = json!("0");
	assert!(packet::analyse_local(&serde_json::to_vec(&v).unwrap(), b"", &e).is_err());
	v["native_calls"] = json!("1");
	v["full_u64_return"] = json!("17179869184");
	v["output_hex"] = json!(artifact::hex(&[0xa5; 256]));
	v["output_sha256"] = json!(artifact::sha(&[0xa5; 256]));
	assert_eq!(
		packet::analyse_local(&serde_json::to_vec(&v).unwrap(), b"", &e)
			.unwrap()
			.status,
		17179869184
	);
	v["full_u64_return"] = json!("0");
	assert_eq!(
		packet::analyse_local(&serde_json::to_vec(&v).unwrap(), b"", &e)
			.unwrap()
			.status,
		0
	);
}
#[test]
fn local_return_requires_whole_frame_context_and_image() {
	let (e, v) = packet_fixture();
	for key in [
		"qualified_image_sha256",
		"protocol_sha256",
		"input0_sha256",
		"input1_sha256",
		"input0_after_sha256",
		"input1_after_sha256",
		"call_spec_sha256",
	] {
		let mut bad = v.clone();
		bad[key] = json!("44".repeat(32));
		assert!(
			packet::analyse_local(&serde_json::to_vec(&bad).unwrap(), b"", &e).is_err(),
			"{key}"
		);
	}
	let mut extra = v.clone();
	extra["passed"] = json!(true);
	assert!(packet::analyse_local(&serde_json::to_vec(&extra).unwrap(), b"", &e).is_err());
	assert!(packet::analyse_local(&serde_json::to_vec(&v).unwrap(), b"unexpected", &e).is_err());
}
#[test]
fn exact_fraction_parser_rejects_noncanonical_or_oversized_input() {
	for s in [
		"-0", "01", "1/0", "1/2/3", "2/4", "1/1", "0.5", "+1", "1/-2",
	] {
		assert!(exact::Rat::parse(s).is_err(), "{s}");
	}
	assert!(exact::Rat::parse(&"1".repeat(1235)).is_err());
	assert_eq!(
		exact::Rat::parse("-1/2")
			.unwrap()
			.add(&exact::Rat::parse("1/2").unwrap())
			.unwrap(),
		exact::Rat::integer(0)
	);
}
#[test]
fn root_mass_and_duplicate_atoms_cannot_be_silently_fixed() {
	for rows in [
		json!([["0", "1/2"]]),
		json!([["0", "1"], ["0", "1"]]),
		json!([["0", "0"], ["1", "1"]]),
		json!([[0, "1"]]),
	] {
		assert!(exact::distribution(&rows).is_err());
	}
}
#[test]
fn interior_stoploss_failure_is_not_hidden_by_equal_mean() {
	let new = exact::distribution(&json!([["-1", "1/2"], ["1", "1/2"]])).unwrap();
	let old = exact::distribution(&json!([["0", "1"]])).unwrap();
	let knots = exact::all_stoploss(&new, &old).unwrap();
	assert_eq!(knots.len(), 3);
	assert_eq!(knots[0].1, exact::Rat::integer(0));
	assert_eq!(knots[2].1, exact::Rat::integer(0));
	assert_eq!(knots[1].1, exact::Rat::parse("1/2").unwrap());
}
#[test]
fn group_cvar_is_mixture_before_quantile() {
	let mut roots = vec![exact::distribution(&json!([["0", "1"]])).unwrap(); 16];
	roots[0] = exact::distribution(&json!([["-16", "1"]])).unwrap();
	let (cvar, es0) = exact::metrics(&exact::mixture(&roots).unwrap()).unwrap();
	assert_eq!(cvar, exact::Rat::integer(-16));
	assert_eq!(es0, exact::Rat::integer(1));
	assert_ne!(cvar, exact::Rat::integer(-1)); // averaging 16 per-root CVaRs is invalid
}
#[test]
fn full_support_proves_outer_tails_and_exact_intervals() -> Result<()> {
	let new = exact::distribution(&json!([["1", "1"]]))?;
	let old = exact::distribution(&json!([["0", "1"]]))?;
	let knots = exact::all_stoploss(&new, &old)?;
	assert!(knots.iter().all(|(_, v)| *v <= exact::Rat::integer(0)));
	for t in ["-10", "0", "1/2", "1", "10"] {
		let t = exact::Rat::parse(t)?;
		assert!(
			exact::stoploss(&new, &t)?.sub(&exact::stoploss(&old, &t)?)? <= exact::Rat::integer(0)
		);
	}
	Ok(())
}

fn outer_fixture() -> Value {
	fn carrier(v: Value) -> Value {
		json!({"isError":false,"content":[{"type":"text","text":serde_json::to_string(&v).unwrap()}],
			"structuredContent":{"deliberately_untrusted_mirror":"never used for original u64 or identity"}})
	}
	let output = b"{\"complete\":true}\n";
	let stream = |body: &[u8]| {
		json!({"offset":0,"size":body.len(),"next_offset":body.len(),"eof":true,
		"bytes_hex":artifact::hex(body),"text":String::from_utf8(body.to_vec()).unwrap()})
	};
	json!({"schema":"original-MCP-start-status-read-carrier-v1",
		"original_start":carrier(json!({"audit_recorded":true,"job":{"id":"test-job-1",
			"request_digest":"55".repeat(32),"launch_state":"launched","launch_error":null,
			"request_fingerprint":u64::MAX},"launch":{"ok":true},"local_record_pending":false,"reused":false})),
		"original_status":carrier(json!({"audit_recorded":true,"job_id":"test-job-1","state":"succeeded",
			"exit_code":0,"cancelled":false,"timed_out":false,"automatic_retry":false,
			"output_complete":true,"output_durable":true,"terminal_publication_confirmed":true,
			"terminal_publication_protocol":1,"log_bytes":{"stdout":{"seen":output.len(),"stored":output.len()},
			"stderr":{"seen":0,"stored":0}},"log_errors":{"stdout":null,"stderr":null},
			"log_synced":{"stdout":true,"stderr":true},"log_truncated":{"stdout":false,"stderr":false}})),
		"original_read":carrier(json!({"audit_recorded":true,"job_id":"test-job-1",
			"stdout":stream(output),"stderr":stream(b"")}))})
}
fn mutate_original(outer: &mut Value, role: &str, f: impl FnOnce(&mut Value)) {
	let mut v = crate::mcp::rea_evidence::parse_unique_json(
		outer[role]["content"][0]["text"]
			.as_str()
			.unwrap()
			.as_bytes(),
	)
	.unwrap();
	f(&mut v);
	outer[role]["content"][0]["text"] = json!(serde_json::to_string(&v).unwrap());
}
#[test]
fn original_outer_job_and_request_digest_are_exact() {
	let good = outer_fixture();
	assert_eq!(
		local::original_terminal(&good, "test-job-1", &"55".repeat(32)).unwrap(),
		json!({"complete":true})
	);
	assert!(local::original_terminal(&good, "other-job", &"55".repeat(32)).is_err());
	assert!(local::original_terminal(&good, "test-job-1", &"66".repeat(32)).is_err());
	for role in ["original_start", "original_status", "original_read"] {
		let mut bad = good.clone();
		mutate_original(&mut bad, role, |v| {
			if role == "original_start" {
				v["job"]["id"] = json!("other-job");
			} else {
				v["job_id"] = json!("other-job");
			}
		});
		assert!(
			local::original_terminal(&bad, "test-job-1", &"55".repeat(32)).is_err(),
			"{role}"
		);
	}
}
#[test]
fn original_outer_nonzero_or_cancelled_terminal_refused() {
	for (key, value) in [
		("exit_code", json!(2)),
		("state", json!("failed")),
		("cancelled", json!(true)),
		("timed_out", json!(true)),
		("automatic_retry", json!(true)),
	] {
		let mut bad = outer_fixture();
		mutate_original(&mut bad, "original_status", |v| v[key] = value);
		assert!(
			local::original_terminal(&bad, "test-job-1", &"55".repeat(32)).is_err(),
			"{key}"
		);
	}
}
#[test]
fn original_outer_complete_durable_and_full_logs_required() {
	for key in [
		"output_complete",
		"output_durable",
		"terminal_publication_confirmed",
	] {
		let mut bad = outer_fixture();
		mutate_original(&mut bad, "original_status", |v| {
			v.as_object_mut().unwrap().remove(key);
		});
		assert!(
			local::original_terminal(&bad, "test-job-1", &"55".repeat(32)).is_err(),
			"{key}"
		);
	}
	for case in 0..5 {
		let mut bad = outer_fixture();
		if case < 2 {
			mutate_original(&mut bad, "original_status", |v| {
				if case == 0 {
					v["log_truncated"]["stdout"] = json!(true);
				} else {
					v["log_bytes"]["stdout"]["stored"] = json!(0);
				}
			});
		} else {
			mutate_original(&mut bad, "original_read", |v| match case {
				2 => v["stdout"]["eof"] = json!(false),
				3 => v["stdout"]["offset"] = json!(1),
				_ => v["stdout"]["text"] = json!("different"),
			});
		}
		assert!(
			local::original_terminal(&bad, "test-job-1", &"55".repeat(32)).is_err(),
			"case{case}"
		);
	}
}
#[test]
fn original_outer_opaque_or_missing_start_refused() {
	assert!(local::original_terminal(&json!({"x":1}), "test-job-1", &"55".repeat(32)).is_err());
	let mut missing = outer_fixture();
	missing.as_object_mut().unwrap().remove("original_start");
	assert!(local::original_terminal(&missing, "test-job-1", &"55".repeat(32)).is_err());
	let mut duplicate = outer_fixture();
	duplicate["original_status"]["content"][0]["text"] =
		json!("{\"job_id\":\"test-job-1\",\"job_id\":\"other\"}");
	assert!(local::original_terminal(&duplicate, "test-job-1", &"55".repeat(32)).is_err());
	let mut wrong = outer_fixture();
	wrong["original_start"]["isError"] = json!(true);
	assert!(local::original_terminal(&wrong, "test-job-1", &"55".repeat(32)).is_err());
}
