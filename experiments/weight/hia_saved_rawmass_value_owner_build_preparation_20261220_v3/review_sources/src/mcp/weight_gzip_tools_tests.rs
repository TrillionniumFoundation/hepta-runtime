// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

fn patch_value() -> Value {
	json!({"request_id":"1".repeat(64),"source_path":"/research/source.gz","target_path":"/research/target.gz",
		"expected_source_sha256":"2".repeat(64),"expected_target_sha256":"3".repeat(64),
		"expected_source_head_sha256":"4".repeat(64),"expected_target_head_sha256":"5".repeat(64),
		"problem_sha256":"6".repeat(64),"protocol_sha256":"7".repeat(64),
		"squared_q_step":{"numerator_hex":"1a","denominator_hex":"100"}})
}

#[test]
fn gzip_f64_mcp_wrappers_preserve_every_original_request_field() {
	let value = patch_value();
	let wrapped: PatchParams = serde_json::from_value(value.clone()).unwrap();
	let core: f64_gzip::PatchRequest = wrapped.into();
	assert_eq!(serde_json::to_value(core).unwrap(), value);
	let artifact = format!("wg64_{}", "8".repeat(64));
	let restore = json!({"request_id":"9".repeat(64),"artifact_id":artifact});
	let core: f64_gzip::RestoreRequest = serde_json::from_value::<RestoreParams>(restore.clone())
		.unwrap()
		.into();
	assert_eq!(serde_json::to_value(core).unwrap(), restore);
	let gates = [
		json!({"kind":"saved_raw_mass_root_loss","contract_path":"/research/value.json","contract_sha256":"f".repeat(64)}),
		json!({"kind":"saved_original_q147_gate","contract_path":"/research/frozen-original46686.json","contract_sha256":"f".repeat(64)}),
		json!({"kind":"head_identity","expected_head_sha256":"a".repeat(64)}),
		json!({"kind":"saved_policy_identity","receipt_path":"/research/worker.json","receipt_sha256":"a".repeat(64),
			"owner_receipt_path":"/research/owner.json","owner_receipt_sha256":"b".repeat(64),
			"execution_receipt_path":"/research/outer.json","execution_receipt_sha256":"c".repeat(64),
			"protocol_sha256":"d".repeat(64),"expected_actions_sha256":"e".repeat(64),"hidden_sha256":"f".repeat(64),"masks_sha256":"0".repeat(64)}),
	];
	for gate in gates {
		let value = json!({"request_id":"1".repeat(64),"artifact_id":artifact,"gate":gate});
		let core: f64_gzip::ValidateRequest =
			serde_json::from_value::<ValidateParams>(value.clone())
				.unwrap()
				.into();
		assert_eq!(serde_json::to_value(core).unwrap(), value);
	}
}

#[test]
fn gzip_f64_mcp_unknown_fields_cannot_select_an_installation_or_widen_a_gate() {
	for name in [
		"kernel_path",
		"compiler",
		"profile_path",
		"profile_sha256",
		"backend",
		"state_dir",
	] {
		let mut value = patch_value();
		value[name] = json!("caller-selected");
		assert!(
			serde_json::from_value::<PatchParams>(value).is_err(),
			"{name}"
		);
	}
	let mut value = patch_value();
	value["squared_q_step"]["tolerance"] = json!(0.1);
	assert!(serde_json::from_value::<PatchParams>(value).is_err());
	let value = json!({"request_id":"1".repeat(64),"artifact_id":format!("wg64_{}","2".repeat(64)),
		"gate":{"kind":"head_identity","expected_head_sha256":"3".repeat(64),"skip_identity":true}});
	assert!(serde_json::from_value::<ValidateParams>(value).is_err());
}

#[test]
fn gzip_f64_mcp_schemas_keep_bounds_and_closed_objects() {
	let patch = serde_json::to_value(schemars::schema_for!(PatchParams)).unwrap();
	assert_eq!(patch["additionalProperties"], false);
	assert_eq!(patch["properties"]["request_id"]["maxLength"], 64);
	assert_eq!(patch["properties"]["source_path"]["maxLength"], 4096);
	let budget = serde_json::to_value(schemars::schema_for!(SquaredBudget)).unwrap();
	assert_eq!(budget["additionalProperties"], false);
	assert_eq!(budget["properties"]["numerator_hex"]["maxLength"], 2048);
	let gate = serde_json::to_value(schemars::schema_for!(Gate)).unwrap();
	let alternatives = gate["oneOf"]
		.as_array()
		.or_else(|| gate["anyOf"].as_array())
		.unwrap();
	assert_eq!(alternatives.len(), 4);
	for option in alternatives {
		assert_eq!(option["additionalProperties"], false);
	}
	let subject = serde_json::to_value(schemars::schema_for!(SubjectParams)).unwrap();
	assert_eq!(subject["properties"]["artifact_id"]["maxLength"], 69);
}

#[test]
fn gzip_f64_mcp_operator_installation_requires_explicit_historical_profile_scope() {
	let good = Installation {
		schema: "hepta.weight.gzip-f64-mcp-installation.research.v1".into(),
		profile_path: "/research/profile.json".into(),
		profile_sha256: "a".repeat(64),
		kernel_path: "/research/patch.so".into(),
		original_profile_is_qualification_snapshot: true,
	};
	if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
		assert!(good.validate().is_ok());
	}
	let mut bad = good.clone();
	bad.original_profile_is_qualification_snapshot = false;
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.profile_sha256 = "A".repeat(64);
	assert!(bad.validate().is_err());
	let mut bad = good.clone();
	bad.kernel_path = "/research/../patch.so".into();
	assert!(bad.validate().is_err());
	let mut bad = good;
	bad.profile_path = "profile.json".into();
	assert!(bad.validate().is_err());
}

#[test]
fn gzip_f64_value_owner_declares_all_twelve_implementation_members() {
	let pins: [(&[u8], &str); 12] = [
		(include_bytes!("weight_artifact_f64_gzip.rs"), "3fdd2a031172f3703ecc6a4770f45234bc051fe0efed13fb332462648138bd0e"),
		(include_bytes!("weight_artifact_f64_gzip_codec.rs"), "482dd527a53e7a0465a803d3b8c8b411d38ee964d1d5e4d7d7dae0cb6eb513d3"),
		(include_bytes!("weight_artifact_f64_gzip_kernel.rs"), "46870326fbd1c5cb7bebcbf6981f23a2c1489b833da1f1fa90183e023a9096c3"),
		(include_bytes!("weight_q147_original_gate.rs"), "1d76d8a5b2ee3cdfb26ed67e539d5d377dd84270fe74dff94fc92d7a69c09c98"),
		(include_bytes!("weight_saved_rawmass_value_gate.rs"), "e63b346a8ef79c4e9313ab2a1b51ea047f4d8ce46f9af1a909d9608215314f3c"),
		(include_bytes!("weight_saved_rawmass_value_pins.json"), "634c44765126bc22d777c1e7fa76cdb961d0c7a5d69fbcb0b88de41bbbdab97f"),
		(include_bytes!("weight_saved_value_transaction.rs"), "38ff4ff18d1f0d9738c87f58e192d7e24eb28b87dede1a7283b4f1665a14bd6c"),
		(include_bytes!("weight_artifact.rs"), "1227afbc79779480b06207e6171d88226cf3da76675680c65c8ec0825e11d0d2"),
		(include_bytes!("weight_artifact_cohort.rs"), "638ef4bbfad384cf11dad21030fd01736922c83fc4d0b7495523d00dd2f8cdd7"),
		(include_bytes!("weight_artifact_hia_patch.rs"), "9ffcb2375db1ebba524f1f82d4b25637b81d647a1639645685cf8b860936f7a1"),
		(include_bytes!("rea_files.rs"), "a4c920dd16647f3a61cbf1f9e68b9510ae123d2d7b2a8fd6b72f13ec147f0d11"),
		(include_bytes!("../../Cargo.lock"), "1509860cac0e7f26e6a845edfec1c87ae3bd92380ecaa357457e5263e861d631"),
	];
	for (bytes, expected) in pins {
		assert_eq!(Sha256::digest(bytes).iter().map(|byte| format!("{byte:02x}")).collect::<String>(), expected);
	}
}

#[test]
fn gzip_f64_value_transaction_fields_are_typed_without_acceptance_booleans() {
	let value = json!({"request_id":"a".repeat(64),"patch":patch_value(),
		"value_contract_path":"/research/value.json","value_contract_sha256":"b".repeat(64)});
	let parsed: ValueTransactionParams = serde_json::from_value(value.clone()).unwrap();
	let core: f64_gzip::TransactionRequest = parsed.into();
	assert_eq!(serde_json::to_value(core).unwrap(), value);
	for name in ["passed", "NDU_quality_admitted", "allow_loss", "state_dir", "kernel_path"] {
		let mut bad = value.clone();
		bad[name] = json!(true);
		assert!(serde_json::from_value::<ValueTransactionParams>(bad).is_err());
	}
}
