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
fn embedded_catalog_matches_the_current_hepta_native_profile() {
	// Complete catalog bytes from the independently frozen typed-v3 Agent catalog.
	// This transport pin does not qualify an installed Worker or a source/cold pair.
	assert_eq!(
		catalog_sha256(),
		"ef5f340c5cfb09855528cc3183b96171669aa0f3ca7c10336657573eb86fce58"
	);
}

fn canonical_tool_value(value: &Value) -> Value {
	match value {
		Value::Object(fields) => Value::Object(
			fields
				.iter()
				.map(|(name, value)| (name.clone(), canonical_tool_value(value)))
				.collect::<BTreeMap<_, _>>()
				.into_iter()
				.collect(),
		),
		Value::Array(values) => Value::Array(values.iter().map(canonical_tool_value).collect()),
		other => other.clone(),
	}
}

fn tool_contract_digest(tools: &[Value]) -> String {
	let mut tools = tools.to_vec();
	tools.sort_by(|left, right| {
		left["name"]
			.as_str()
			.unwrap()
			.cmp(right["name"].as_str().unwrap())
	});
	sha256(&serde_json::to_vec(&canonical_tool_value(&Value::Array(tools))).unwrap())
}

fn deployed_digest_matches_registered_tools(deployed: &Value) -> bool {
	let source: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	let mut registered = source["tools"].as_array().unwrap().clone();
	for tool in &mut registered {
		let title = tool["name"]
			.as_str()
			.unwrap()
			.replace('_', " ")
			.to_uppercase();
		assert!(tool
			.as_object_mut()
			.unwrap()
			.insert("title".into(), json!(title))
			.is_none());
	}
	let expected = tool_contract_digest(&registered);
	assert_eq!(
		expected,
		"8c4c4181708329cc28c43acdaa36807ae7992710dcfd3350bd3c5ac0f1cb6f00"
	);
	let Some(declared) = deployed["tools"].as_array() else {
		return false;
	};
	deployed["schema"] == "hepta-native-tool-contract-v1"
		&& deployed["tool_count"].as_u64() == Some(TOOLS.len() as u64)
		&& deployed["catalog_sha256"] == expected
		&& tool_contract_digest(declared) == expected
}

#[test]
fn deployed_catalog_binds_the_actual_embedded_bytes_and_all_eleven_tools() {
	let source: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	let deployed: Value = serde_json::from_str(include_str!(
		"../../deploy/contracts/hepta-hia-agent-native-v1.json"
	))
	.unwrap();
	// The complete source-file hash and the sorted, titled tool-contract hash
	// intentionally bind different bytes. Verify both against their own authority.
	assert!(deployed_digest_matches_registered_tools(&deployed));
	assert_ne!(deployed["catalog_sha256"], catalog_sha256());
	assert_eq!(deployed["tool_count"], TOOLS.len());
	let expected: BTreeMap<_, _> = source["tools"]
		.as_array()
		.unwrap()
		.iter()
		.map(|tool| (tool["name"].as_str().unwrap(), tool))
		.collect();
	let declared = deployed["tools"].as_array().unwrap();
	assert_eq!(declared.len(), expected.len());
	let mut observed = BTreeMap::new();
	for tool in declared {
		let name = tool["name"].as_str().unwrap();
		assert!(
			observed.insert(name, ()).is_none(),
			"duplicate deployed tool"
		);
		let mut application = tool.as_object().unwrap().clone();
		let title = application.remove("title").unwrap();
		assert_eq!(title, name.replace('_', " ").to_uppercase());
		assert_eq!(&Value::Object(application), expected[name]);
	}
}

#[test]
fn deployed_catalog_digest_domains_and_rehashed_tool_drift_are_rejected() {
	let deployed: Value = serde_json::from_str(include_str!(
		"../../deploy/contracts/hepta-hia-agent-native-v1.json"
	))
	.unwrap();
	for wrong_digest in [
		catalog_sha256(),
		sha256(include_bytes!(
			"../../deploy/contracts/hepta-hia-agent-native-v1.json"
		)),
	] {
		let mut changed = deployed.clone();
		changed["catalog_sha256"] = json!(wrong_digest);
		assert!(!deployed_digest_matches_registered_tools(&changed));
	}
	for pointer in [
		"/tools/0/title",
		"/tools/0/description",
		"/tools/0/annotations/readOnlyHint",
		"/tools/0/inputSchema/additionalProperties",
	] {
		let mut changed = deployed.clone();
		let field = changed.pointer_mut(pointer).unwrap();
		*field = if field.is_boolean() {
			json!(1)
		} else {
			json!("unreviewed drift")
		};
		changed["catalog_sha256"] =
			json!(tool_contract_digest(changed["tools"].as_array().unwrap()));
		assert!(
			!deployed_digest_matches_registered_tools(&changed),
			"{pointer}"
		);
	}
	let mut reversed = deployed.clone();
	reversed["tools"].as_array_mut().unwrap().reverse();
	assert!(deployed_digest_matches_registered_tools(&reversed));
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
		("/checker", "native_selection_sha256"),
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
fn typed_workspace_v3_is_the_only_additional_import_format() {
	let mut request = json!({"catalog_sha256":"a".repeat(64), "context":profile(),
		"request_key":"typed-v3-import", "change":{"kind":"import",
		"format":"typed-workspace-json.v3", "source":reference()}});
	for format in ["hia-asm.v1", "core-json", "typed-workspace-json.v3"] {
		request["change"]["format"] = json!(format);
		validate_input("hia_candidate", &request).unwrap();
	}
	for format in [
		"typed-workspace-json.v2",
		"typed-workspace-json.v4",
		"typed-workspace-json.v5",
		"typed-workspace-json",
		"hepta.hia.core-workspace.v3",
	] {
		request["change"]["format"] = json!(format);
		assert!(validate_input("hia_candidate", &request).is_err(), "{format}");
	}
}

#[test]
fn typed_workspace_import_keeps_artifact_and_context_authority_closed() {
	let request = json!({"catalog_sha256":"a".repeat(64), "context":profile(),
		"request_key":"typed-v3-closed", "change":{"kind":"import",
		"format":"typed-workspace-json.v3", "source":reference()}});
	validate_input("hia_candidate", &request).unwrap();
	for (pointer, field) in [
		("/change", "native_helpers_manifest"),
		("/change", "compiler"),
		("/change/source", "path"),
		("/context", "authority"),
	] {
		let mut changed = request.clone();
		changed.pointer_mut(pointer).unwrap().as_object_mut().unwrap()
			.insert(field.into(), json!("caller-selected"));
		assert!(validate_input("hia_candidate", &changed).is_err(), "{pointer}/{field}");
	}
	let mut changed = request;
	changed["change"]["source"] = json!({"id":"unbound"});
	assert!(validate_input("hia_candidate", &changed).is_err());
}

#[test]
fn typed_workspace_discovery_keeps_original_bounded_versioned_reads() {
	let mut request = json!({"section":"language",
		"language_schema":"hepta.hia.core-workspace.v3", "max_bytes":512});
	validate_input("hia_describe", &request).unwrap();
	request["section"] = json!("examples");
	request["max_bytes"] = json!(65536);
	validate_input("hia_describe", &request).unwrap();
	request["max_bytes"] = json!(65537);
	assert!(validate_input("hia_describe", &request).is_err());
	request["max_bytes"] = json!(512);
	request["native_selection"] = json!("caller-selected");
	assert!(validate_input("hia_describe", &request).is_err());
	// The selector only requests versioned data. Actual installed capability
	// and native execution are established by the selected Worker, not this schema.
}
