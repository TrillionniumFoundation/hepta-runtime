// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Boundary regressions for the registered HIA application contract.

use super::*;

fn reference() -> Value {
	json!({"id":"item", "sha256":"a".repeat(64), "uri":"hia://artifacts/issued-item"})
}
fn profile() -> Value {
	json!({"id":"profile", "sha256":"b".repeat(64)})
}
fn verify_request() -> Value {
	json!({"catalog_sha256":"a".repeat(64), "context":profile(), "request_key":"verify-1",
		"candidate":reference(), "base_program":null, "validation_profile":profile(),
		"subject":{"kind":"core"}, "claims":["core_admission"]})
}

#[test]
fn all_tools_expose_the_exact_reviewed_schemas() {
	let source: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	assert_eq!(source["tools"].as_array().unwrap().len(), TOOLS.len());
	for tool in source["tools"].as_array().unwrap() {
		let name = tool["name"].as_str().unwrap();
		assert_eq!(
			&*input_schema(name),
			tool["inputSchema"].as_object().unwrap()
		);
		assert_eq!(
			&*output_schema(name),
			tool["outputSchema"].as_object().unwrap()
		);
		assert_eq!(tool["inputSchema"]["additionalProperties"], false);
	}
}

#[test]
fn arbitrary_executables_and_unknown_nested_authority_are_not_tool_arguments() {
	let mut request = json!({"section":"manifest"});
	validate_input("hia_describe", &request).unwrap();
	request["executable"] = json!("/bin/sh");
	assert!(validate_input("hia_describe", &request).is_err());
	let mut request = verify_request();
	validate_input("hia_verify", &request).unwrap();
	request["context"]["authority"] = json!(true);
	assert!(validate_input("hia_verify", &request).is_err());
	assert!(validate_input("hia_unregistered", &json!({})).is_err());
}

#[test]
fn equivalence_and_refinement_cannot_omit_their_actual_subjects() {
	let mut request = verify_request();
	request["claims"] = json!(["behavior_equivalence"]);
	assert!(validate_input("hia_verify", &request).is_err());
	request["base_program"] = reference();
	validate_input("hia_verify", &request).unwrap();
	request["claims"] = json!(["lowering_refinement"]);
	assert!(validate_input("hia_verify", &request).is_err());
	request["subject"] = json!({"kind":"canonical_lowering", "backend_profile":profile(), "lowering_profile":profile()});
	validate_input("hia_verify", &request).unwrap();
	request["claims"] = json!(["encoding_check"]);
	assert!(validate_input("hia_verify", &request).is_err());
}

#[test]
fn version_numbers_remain_lossless_and_bounded() {
	let mut request = json!({"catalog_sha256":"a".repeat(64), "context":profile(), "request_key":"adopt-1",
		"target_slot":"main", "expected_current":{"generation":"18446744073709551615", "epoch":"0"},
		"candidate_artifact":reference(), "evaluation_receipt":reference(), "verification_receipts":[reference()]});
	validate_input("hia_adopt", &request).unwrap();
	request["expected_current"]["generation"] = json!("18446744073709551616");
	assert!(validate_input("hia_adopt", &request).is_err());
	request["expected_current"]["generation"] = json!(9007199254740992_u64);
	assert!(validate_input("hia_adopt", &request).is_err());
	request["expected_current"]["generation"] = json!("01");
	assert!(validate_input("hia_adopt", &request).is_err());
}

#[test]
fn accepted_operations_cannot_claim_a_completed_result() {
	let mut response = json!({"contract_version":CONTRACT_VERSION, "request_id":"req-1", "status":"accepted",
		"operation":{"host":"test", "job_id":"job-1", "request_sha256":"a".repeat(64), "report_artifact":null}});
	validate_output("hia_emit", &response).unwrap();
	response["result"] = json!({});
	assert!(validate_output("hia_emit", &response).is_err());
	response.as_object_mut().unwrap().remove("result");
	response["status"] = json!("completed");
	assert!(validate_output("hia_emit", &response).is_err());
}

#[test]
fn emission_cannot_claim_execution_adoption_or_a_hidden_compiler() {
	let result = json!({"candidate":reference(), "native_artifact":reference(), "build_receipt":reference(),
		"backend_profile":profile(), "target_profile":profile(), "codegen_backend":"hia-direct",
		"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":false,
		"native_execution_observed":false, "adopted":false});
	let response = json!({"contract_version":CONTRACT_VERSION, "request_id":"emit-1", "status":"completed", "result":result});
	validate_output("hia_emit", &response).unwrap();
	for field in [
		"llvm_codegen_used",
		"external_assembler_used",
		"native_execution_observed",
		"adopted",
	] {
		let mut changed = response.clone();
		changed["result"][field] = json!(true);
		assert!(validate_output("hia_emit", &changed).is_err(), "{field}");
	}
}

#[test]
fn resource_uris_are_exact_opaque_names_and_pages_are_bounded() {
	validate_input(
		"hia_resource_read",
		&json!({"uri":"hia://artifacts/issued~item", "max_bytes":512}),
	)
	.unwrap();
	for uri in [
		"hia://artifacts/../escape",
		"hia://artifacts/a?hash=x",
		"hia://artifacts/",
		"file:///tmp/a",
		"hia://artifacts/a/b",
	] {
		assert!(
			validate_input("hia_resource_read", &json!({"uri":uri})).is_err(),
			"{uri}"
		);
	}
	assert!(validate_input(
		"hia_resource_read",
		&json!({"uri":"hia://artifacts/a", "max_bytes":65537})
	)
	.is_err());
	assert!(validate_input(
		"hia_resource_read",
		&json!({"uri":"hia://artifacts/a", "authority":true})
	)
	.is_err());
}

#[test]
fn a_new_schema_constraint_cannot_be_silently_ignored() {
	assert!(validate_vocabulary(
		&json!({"type":"string", "unimplemented_constraint":true}),
		&mut BTreeMap::new()
	)
	.is_err());
}

#[test]
fn maximum_escaped_read_page_fits_the_actual_dual_content_wire_limit() {
	let response = json!({"contract_version":CONTRACT_VERSION, "request_id":"page-1", "status":"completed",
		"result":{"artifact":reference(), "encoding":"utf8", "content":"\0".repeat(65536), "next_cursor":null}});
	validate_output("hia_read", &response).unwrap();
	assert!(serde_json::to_vec(&response).unwrap().len() < MAX_WORKER_BYTES);
	let result = wire(response).unwrap();
	assert!(
		serde_json::to_vec(&result).unwrap().len() < crate::utils::truncation::MAX_RESULT_BYTES
	);
	validate_input(
		"hia_describe",
		&json!({"section":"manifest", "max_bytes":512.0}),
	)
	.unwrap();
}

fn scoped_verification_response() -> Value {
	serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap()
}

#[test]
fn every_proof_outcome_carries_its_scope_without_global_authority() {
	for status in ["proved", "refuted", "unknown", "unsupported", "not_run"] {
		let mut response = scoped_verification_response();
		response["result"]["checks"][0]["status"] = json!(status);
		validate_output("hia_verify", &response).unwrap();
		let encoded = wire(response).unwrap();
		assert!(serde_json::to_vec(&encoded).unwrap().len() < MAX_WORKER_BYTES);
	}
}

#[test]
fn legacy_proofs_and_missing_scope_or_checker_identity_are_rejected() {
	let valid = scoped_verification_response();
	validate_output("hia_verify", &valid).unwrap();
	for field in [
		"schema",
		"subject",
		"property",
		"profile",
		"assumptions",
		"checker",
		"unproved_obligations",
		"global_safety_proved",
		"execution_authority_granted",
		"assumptions_artifact",
		"evidence_artifact",
	] {
		let mut changed = valid.clone();
		changed["result"]["checks"][0]
			.as_object_mut()
			.unwrap()
			.remove(field);
		assert!(validate_output("hia_verify", &changed).is_err(), "{field}");
	}
	for (path, field) in [
		("/subject", "candidate"),
		("/subject", "candidate_core_sha256"),
		("/subject", "base_program"),
		("/subject", "base_core_sha256"),
		("/subject", "context"),
		("/subject", "target_profile"),
		("/property", "statement"),
		("/checker", "method"),
		("/checker", "python"),
		("/checker/installation", "worker_sha256"),
		("/checker/installation", "backend_sha256"),
		("/checker/installation", "catalog_sha256"),
		("/checker/python", "version"),
	] {
		let mut changed = valid.clone();
		changed["result"]["checks"][0]
			.pointer_mut(path)
			.unwrap()
			.as_object_mut()
			.unwrap()
			.remove(field);
		assert!(
			validate_output("hia_verify", &changed).is_err(),
			"{path}/{field}"
		);
	}
}

#[test]
fn proof_results_cannot_erase_obligations_or_claim_global_safety() {
	let valid = scoped_verification_response();
	for field in ["global_safety_proved", "execution_authority_granted"] {
		let mut changed = valid.clone();
		changed["result"]["checks"][0][field] = json!(true);
		assert!(validate_output("hia_verify", &changed).is_err(), "{field}");
	}
	for field in ["assumptions", "unproved_obligations"] {
		let mut changed = valid.clone();
		changed["result"]["checks"][0][field] = json!([]);
		assert!(validate_output("hia_verify", &changed).is_err(), "{field}");
	}
	for field in ["assumptions_artifact", "evidence_artifact"] {
		let mut changed = valid.clone();
		changed["result"]["checks"][0][field] = Value::Null;
		assert!(validate_output("hia_verify", &changed).is_err(), "{field}");
	}
	let mut changed = valid;
	changed["result"]["checks"][0]["checker"]["solver"] = json!({
		"name":"Z3", "version":"4.16", "binding_sha256":"a".repeat(64)
	});
	assert!(validate_output("hia_verify", &changed).is_err());
}

#[test]
fn lowering_plan_and_native_proofs_retain_the_exact_selected_subject() {
	for (kind, fields) in [
		(
			"canonical_lowering",
			vec![
				("backend_profile", profile()),
				("lowering_profile", profile()),
			],
		),
		(
			"agent_machine_plan",
			vec![
				("backend_profile", profile()),
				("plan_profile", profile()),
				("plan", reference()),
			],
		),
		(
			"native_artifact",
			vec![
				("backend_profile", profile()),
				("native_artifact", reference()),
				("build_receipt", reference()),
			],
		),
	] {
		let mut response = scoped_verification_response();
		response["result"]["subject"]["kind"] = json!(kind);
		response["result"]["checks"][0]["subject"]["kind"] = json!(kind);
		for (name, value) in &fields {
			response["result"]["subject"][name] = value.clone();
			response["result"]["checks"][0]["subject"][name] = value.clone();
		}
		validate_output("hia_verify", &response).unwrap();
		for (name, _) in &fields {
			let mut changed = response.clone();
			changed["result"]["checks"][0]["subject"]
				.as_object_mut()
				.unwrap()
				.remove(*name);
			assert!(
				validate_output("hia_verify", &changed).is_err(),
				"{kind}/{name}"
			);
		}
	}
}

#[test]
fn conditional_delivery_validates_only_the_selected_then_or_else_branch() {
	let schema = json!({
		"type":"object",
		"if":{"properties":{"delivery":{"const":"shared"}}, "required":["delivery"]},
		"then":{"properties":{"linked":{"const":true}}, "required":["linked"]},
		"else":{"properties":{"linked":{"const":false}}, "required":["linked"]}
	});
	validate_vocabulary(&schema, &mut BTreeMap::new()).unwrap();
	for (value, accepted) in [
		(json!({"delivery":"shared", "linked":true}), true),
		(json!({"delivery":"shared", "linked":false}), false),
		(json!({"delivery":"shared"}), false),
		(json!({"delivery":"object", "linked":false}), true),
		(json!({"delivery":"object", "linked":true}), false),
		(json!({"linked":false}), true),
		(json!({"linked":true}), false),
		(json!({}), false),
	] {
		assert_eq!(
			check(&schema, &value, "delivery", 0).is_ok(),
			accepted,
			"{value}"
		);
	}
	// A standalone else is inactive under JSON Schema; vocabulary remains checked.
	let inactive = json!({"else":false});
	validate_vocabulary(&inactive, &mut BTreeMap::new()).unwrap();
	check(&inactive, &json!({}), "inactive", 0).unwrap();
	let malformed = json!({"if":false, "else":{"unreviewedKeyword":true}});
	assert!(validate_vocabulary(&malformed, &mut BTreeMap::new()).is_err());
}

#[test]
fn hia_reference_build_contract_selects_one_exact_catalog() {
	let legacy = include_bytes!("hia_tool_catalog.json");
	let c703 = include_bytes!("hia_tool_catalog_c703_native_v1.json");
	assert_eq!(
		sha256(legacy),
		"b6b8054ce46ae9ceac260e99a3d1beaf5d6c9343bc4c6e5d96281eedd3c3edfd"
	);
	assert_eq!(
		sha256(c703),
		"5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68"
	);
	let selected: &[u8] = if C703_CONTRACT_SELECTED { c703 } else { legacy };
	assert_eq!(CATALOG_BYTES, selected);
	let catalog: Value = serde_json::from_slice(selected).unwrap();
	for tool in catalog["tools"].as_array().unwrap() {
		let name = tool["name"].as_str().unwrap();
		assert_eq!(description(name), tool["description"].as_str().unwrap());
		assert_eq!(
			&*input_schema(name),
			tool["inputSchema"].as_object().unwrap()
		);
		assert_eq!(
			&*output_schema(name),
			tool["outputSchema"].as_object().unwrap()
		);
	}
	assert_eq!(catalog["tools"].as_array().unwrap().len(), 11);
}

#[test]
fn hia_reference_workspace_formats_require_the_explicit_build_contract() {
	for format in [
		"hia-asm.v1",
		"core-json",
		"typed-workspace-json.v3",
		"typed-workspace-json.v6",
		"typed-workspace-json.v7",
	] {
		let request = json!({"catalog_sha256":catalog_sha256(), "context":profile(), "request_key":"workspace",
			"change":{"kind":"import", "format":format, "source":reference()}});
		let admitted = matches!(format, "hia-asm.v1" | "core-json")
			|| (C703_CONTRACT_SELECTED
				&& matches!(
					format,
					"typed-workspace-json.v3" | "typed-workspace-json.v6"
				));
		assert_eq!(
			validate_input("hia_candidate", &request).is_ok(),
			admitted,
			"{format}"
		);
	}
	for field in [
		"contract_profile",
		"build_contract_profile",
		"catalog_path",
		"hia_controller_manifest",
	] {
		let mut request = json!({"section":"manifest"});
		request[field] = json!("c703-native-v1");
		assert!(validate_input("hia_describe", &request).is_err(), "{field}");
	}
}

#[test]
fn hia_reference_selfhost_result_schema_does_not_weaken_linker_conditions() {
	let response = json!({"contract_version":CONTRACT_VERSION, "request_id":"emit-reference", "status":"completed",
		"result":{"candidate":reference(), "native_artifact":reference(), "build_receipt":reference(),
		"backend_profile":profile(), "target_profile":profile(), "codegen_backend":"hia-selfhost",
		"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":false,
		"native_execution_observed":false, "adopted":false}});
	assert_eq!(
		validate_output("hia_emit", &response).is_ok(),
		C703_CONTRACT_SELECTED
	);
	let mut shared = response.clone();
	shared["result"]["selfhost_delivery_profile"] = json!("selfhost-scalar-shared-v1");
	assert!(validate_output("hia_emit", &shared).is_err());
	shared["result"]["linker_used"] = json!(true);
	assert_eq!(
		validate_output("hia_emit", &shared).is_ok(),
		C703_CONTRACT_SELECTED
	);
	for (field, value) in [
		("codegen_backend", json!("hia-direct")),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
		(
			"selfhost_delivery_profile",
			json!("selfhost-scalar-leaf-v1"),
		),
	] {
		let mut invalid = shared.clone();
		invalid["result"][field] = value;
		assert!(validate_output("hia_emit", &invalid).is_err(), "{field}");
	}
	let mut inferred_link = response;
	inferred_link["result"]["linker_used"] = json!(true);
	assert!(validate_output("hia_emit", &inferred_link).is_err());
}

#[test]
fn hia_reference_catalog_does_not_admit_leaf_or_arm_call_selection() {
	let request = json!({"catalog_sha256":catalog_sha256(),"context":profile(),"request_key":"leaf",
		"candidate":reference(),"backend_profile":profile(),"output_kind":"shared",
		"codegen":{"kind":"explicit_scalar_leaf","plan_profile":profile(),"plan":reference()},
		"verification_receipts":[]});
	assert!(validate_input("hia_emit", &request).is_err());
	for tool in TOOLS {
		let schema = input_schema(tool);
		assert_eq!(schema["additionalProperties"], false);
		for field in [
			"selfhost_delivery_profile",
			"selfhost_execution_profile",
			"hosted_scalar_object_profile",
			"hosted_scalar_object_owner_profile",
		] {
			assert!(schema["properties"].get(field).is_none(), "{tool} {field}");
		}
	}
}
