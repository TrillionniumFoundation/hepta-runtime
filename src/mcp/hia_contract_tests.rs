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
fn both_fixed_catalogs_publish_their_exact_definitions_without_union_or_fallback() {
	assert_eq!(
		catalog_sha256(),
		"f212956a6578f782767624f1ec123ffa70c394ae77d0f0cdc8d49665773bd88b"
	);
	assert_eq!(
		catalog_sha256_for(CatalogKind::NativeWorker),
		"b15a2a2a6019c1efc0acf631e73f35d07414237d20d1d75422eeca9c87903846"
	);
	for (kind, bytes) in [
		(CatalogKind::Python, CATALOG_BYTES),
		(CatalogKind::NativeWorker, NATIVE_WORKER_CATALOG_BYTES),
	] {
		let source: Value = serde_json::from_slice(bytes).unwrap();
		for expected in source["tools"].as_array().unwrap() {
			let name = expected["name"].as_str().unwrap();
			let observed = serde_json::to_value(tool_definition(kind, name).unwrap()).unwrap();
			for key in ["name", "description", "inputSchema", "outputSchema"] {
				assert_eq!(observed[key], expected[key], "{kind:?} {name} {key}");
			}
			assert_eq!(observed["title"], name.replace('_', " ").to_uppercase());
			for (key, value) in expected["annotations"].as_object().unwrap() {
				assert_eq!(
					&observed["annotations"][key], value,
					"{kind:?} {name} {key}"
				);
			}
		}
		assert!(tool_definition(kind, "hia_unregistered").is_err());
	}
}

#[test]
fn native_catalog_admits_its_typed_formats_without_changing_default_python_admission() {
	for format in ["typed-workspace-json.v3", "typed-workspace-json.v6"] {
		let arguments = json!({"catalog_sha256":"a".repeat(64), "context":profile(),
			"request_key":"typed-import", "change":{"kind":"import", "format":format,
			"source":reference()}});
		validate_input_for(CatalogKind::NativeWorker, "hia_candidate", &arguments).unwrap();
		assert!(validate_input("hia_candidate", &arguments).is_err());
	}
}

#[test]
fn native_checker_provenance_is_exclusive_and_does_not_advertise_unimplemented_v8_proofs() {
	let python = scoped_verification_response();
	validate_output_for(CatalogKind::NativeWorker, "hia_verify", &python).unwrap();
	let mut native = python.clone();
	let checker = native["result"]["checks"][0]["checker"]
		.as_object_mut()
		.unwrap();
	checker.remove("python");
	checker.insert(
		"native".into(),
		json!({"profile":"installed-native-v1", "image_sha256":"a".repeat(64)}),
	);
	validate_output_for(CatalogKind::NativeWorker, "hia_verify", &native).unwrap();
	assert!(validate_output("hia_verify", &native).is_err());
	let mut both = native.clone();
	both["result"]["checks"][0]["checker"]["python"] =
		python["result"]["checks"][0]["checker"]["python"].clone();
	assert!(validate_output_for(CatalogKind::NativeWorker, "hia_verify", &both).is_err());
	let mut neither = python.clone();
	neither["result"]["checks"][0]["checker"]
		.as_object_mut()
		.unwrap()
		.remove("python");
	assert!(validate_output_for(CatalogKind::NativeWorker, "hia_verify", &neither).is_err());
	for method in [
		"primitive_v8_scalar_equivalence",
		"primitive_v8_scalar_call_equivalence",
	] {
		let mut hosted = python.clone();
		hosted["result"]["checks"][0]["checker"]["method"] = json!(method);
		validate_output("hia_verify", &hosted).unwrap();
		assert!(validate_output_for(CatalogKind::NativeWorker, "hia_verify", &hosted).is_err());
		let mut unsupported_native = native.clone();
		unsupported_native["result"]["checks"][0]["checker"]["method"] = json!(method);
		assert!(
			validate_output_for(CatalogKind::NativeWorker, "hia_verify", &unsupported_native)
				.is_err()
		);
	}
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
