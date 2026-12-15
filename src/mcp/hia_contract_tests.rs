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
fn versioned_arm_owner_catalog_retains_eleven_closed_caller_schemas() {
	let catalog: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	let tools = catalog["tools"].as_array().unwrap();
	assert_eq!(tools.len(), 11);
	let admin_fields = [
		"hosted_scalar_object_profile",
		"hosted_scalar_object_proof_profile",
		"hosted_scalar_object_owner_profile",
		"hosted_scalar_object_lowering_manifest",
		"hosted_scalar_object_lowering_manifest_sha256",
		"hosted_scalar_object_container_manifest",
		"hosted_scalar_object_container_manifest_sha256",
		"hosted_scalar_object_core_admission_manifest",
		"hosted_scalar_object_core_admission_manifest_sha256",
		"hosted_scalar_object_json_decode_manifest",
		"hosted_scalar_object_json_decode_manifest_sha256",
		"hosted_scalar_object_json_canonical_manifest",
		"hosted_scalar_object_json_canonical_manifest_sha256",
		"hosted_scalar_object_packet_manifest",
		"hosted_scalar_object_packet_manifest_sha256",
	];
	assert_eq!(admin_fields.len(), 15);
	for tool in tools {
		let input = &tool["inputSchema"];
		assert_eq!(input["additionalProperties"], false);
		for field in admin_fields {
			assert!(
				input["properties"].get(field).is_none(),
				"{}: {field}",
				tool["name"]
			);
		}
		let result = &tool["outputSchema"]["properties"]["result"]["properties"];
		if !C703_CONTRACT_SELECTED
			&& matches!(tool["name"].as_str(), Some("hia_emit" | "hia_verify"))
		{
			assert_eq!(
				result["hosted_scalar_object_owner_profile"]["enum"],
				json!([
					"hepta.hia.program.arm64-scalar-hia-lowering-object.v1",
					"hepta.hia.program.arm64-scalar-hia-lowering-object.v2",
					"hepta.hia.program.arm64-scalar-hia-lowering-object.v3",
				])
			);
		} else {
			assert!(result.get("hosted_scalar_object_owner_profile").is_none());
		}
	}
	// These are ordinary schema fixtures, not entries into any HIA image.
	for (hosted, triple, format) in [
		(
			"hepta.hia.program.macos-arm64-scalar-object-hosted.v1",
			"arm64-apple-macos13",
			"MACHO64",
		),
		(
			"hepta.hia.program.android-arm64-scalar-object-hosted.v1",
			"aarch64-linux-android",
			"ELF64",
		),
	] {
		for version in [1, 2, 3] {
			let response = json!({
				"contract_version":CONTRACT_VERSION, "request_id":"versioned-object", "status":"completed",
				"result":{
					"candidate":reference(), "native_artifact":reference(), "build_receipt":reference(),
					"backend_profile":profile(), "target_profile":profile(),
					"codegen_backend":"hia-native-arm64", "llvm_codegen_used":false,
					"external_assembler_used":false, "linker_used":false,
					"native_execution_observed":false, "adopted":false,
					"hosted_scalar_object_profile":hosted, "target_triple":triple, "object_format":format,
					"hosted_scalar_object_owner_profile":format!("hepta.hia.program.arm64-scalar-hia-lowering-object.v{version}")
				}
			});
			if C703_CONTRACT_SELECTED {
				// Validate an ordinary result before each unsupported ARM marker.
				let mut ordinary = response.clone();
				for field in [
					"hosted_scalar_object_profile",
					"hosted_scalar_object_owner_profile",
					"target_triple",
					"object_format",
				] {
					ordinary["result"].as_object_mut().unwrap().remove(field);
				}
				ordinary["result"]["codegen_backend"] = json!("hia-direct");
				validate_output("hia_emit", &ordinary).unwrap();
				assert!(validate_output("hia_emit", &response).is_err());
				for field in [
					"hosted_scalar_object_profile",
					"hosted_scalar_object_owner_profile",
					"target_triple",
					"object_format",
					"codegen_backend",
				] {
					let mut changed = ordinary.clone();
					changed["result"][field] = response["result"][field].clone();
					assert!(
						validate_output("hia_emit", &changed).is_err(),
						"{triple}/v{version}/{field}"
					);
				}
				// Ordinary c703 shared delivery may link. ARM markers still cannot
				// introduce the separate supplied-object profile into this catalog.
				let mut linked = ordinary.clone();
				linked["result"]["linker_used"] = json!(true);
				validate_output("hia_emit", &linked).unwrap();
				linked["result"]["hosted_scalar_object_owner_profile"] =
					response["result"]["hosted_scalar_object_owner_profile"].clone();
				assert!(validate_output("hia_emit", &linked).is_err());
				for (field, value) in [
					("native_execution_observed", json!(true)),
					("adopted", json!(true)),
					("packet_sha256", json!("a".repeat(64))),
				] {
					let mut changed = ordinary.clone();
					changed["result"][field] = value;
					assert!(validate_output("hia_emit", &changed).is_err(), "{field}");
				}
			} else {
				validate_output("hia_emit", &response).unwrap();
				for (field, value) in [
					(
						"hosted_scalar_object_owner_profile",
						json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v4"),
					),
					(
						"object_format",
						json!(if format == "ELF64" {
							"MACHO64"
						} else {
							"ELF64"
						}),
					),
					("linker_used", json!(true)),
					("native_execution_observed", json!(true)),
					("adopted", json!(true)),
					("packet_sha256", json!("a".repeat(64))),
				] {
					let mut changed = response.clone();
					changed["result"][field] = value;
					assert!(validate_output("hia_emit", &changed).is_err(), "{field}");
				}
				let mut missing_owner = response.clone();
				missing_owner["result"]
					.as_object_mut()
					.unwrap()
					.remove("hosted_scalar_object_owner_profile");
				assert!(validate_output("hia_emit", &missing_owner).is_err());
			}
		}
	}
}

#[test]
fn six_owner_core_metadata_does_not_create_raw_intake_or_machine_proof_claims() {
	for (triple, format) in [
		("arm64-apple-macos13", "MACHO64"),
		("aarch64-linux-android", "ELF64"),
	] {
		let mut response = scoped_verification_response();
		response["result"]["hosted_scalar_object_owner_profile"] =
			json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3");
		response["result"]["target_triple"] = json!(triple);
		response["result"]["object_format"] = json!(format);
		if C703_CONTRACT_SELECTED {
			let ordinary = scoped_verification_response();
			validate_output("hia_verify", &ordinary).unwrap();
			assert!(validate_output("hia_verify", &response).is_err());
			for field in [
				"hosted_scalar_object_owner_profile",
				"target_triple",
				"object_format",
			] {
				let mut changed = ordinary.clone();
				changed["result"][field] = response["result"][field].clone();
				assert!(
					validate_output("hia_verify", &changed).is_err(),
					"{triple}/{field}"
				);
			}
			for status in ["proved", "refuted", "unknown", "unsupported", "not_run"] {
				let mut admitted = ordinary.clone();
				admitted["result"]["checks"][0]["status"] = json!(status);
				validate_output("hia_verify", &admitted).unwrap();
				let mut unsupported = response.clone();
				unsupported["result"]["checks"][0]["status"] = json!(status);
				assert!(
					validate_output("hia_verify", &unsupported).is_err(),
					"{triple}/{status}"
				);
			}
			for claim in [
				"lowering_refinement",
				"encoding_check",
				"behavior_equivalence",
			] {
				let mut unsupported = response.clone();
				unsupported["result"]["checks"][0]["claim"] = json!(claim);
				unsupported["result"]["checks"][0]["property"]["id"] = json!(claim);
				assert!(
					validate_output("hia_verify", &unsupported).is_err(),
					"{triple}/{claim}"
				);
			}
			for field in ["global_safety_proved", "execution_authority_granted"] {
				let mut changed = ordinary.clone();
				changed["result"]["checks"][0][field] = json!(true);
				assert!(validate_output("hia_verify", &changed).is_err(), "{field}");
			}
			for field in ["raw_intake_observed", "packet_sha256", "owner_entry_count"] {
				let mut changed = ordinary.clone();
				changed["result"][field] = json!(true);
				assert!(validate_output("hia_verify", &changed).is_err(), "{field}");
			}
			let mut missing_evidence = ordinary.clone();
			missing_evidence["result"]["checks"][0]
				.as_object_mut()
				.unwrap()
				.remove("evidence_artifact");
			assert!(validate_output("hia_verify", &missing_evidence).is_err());
		} else {
			validate_output("hia_verify", &response).unwrap();
			for status in ["proved", "refuted", "unknown", "unsupported", "not_run"] {
				let mut changed = response.clone();
				changed["result"]["checks"][0]["status"] = json!(status);
				validate_output("hia_verify", &changed).unwrap();
				assert_eq!(changed["result"]["checks"][0]["status"], status);
			}
			for claim in [
				"lowering_refinement",
				"encoding_check",
				"behavior_equivalence",
			] {
				let mut changed = response.clone();
				changed["result"]["checks"][0]["claim"] = json!(claim);
				changed["result"]["checks"][0]["property"]["id"] = json!(claim);
				assert!(validate_output("hia_verify", &changed).is_err(), "{claim}");
			}
			for field in ["global_safety_proved", "execution_authority_granted"] {
				let mut changed = response.clone();
				changed["result"]["checks"][0][field] = json!(true);
				assert!(validate_output("hia_verify", &changed).is_err());
			}
			for field in ["raw_intake_observed", "packet_sha256", "owner_entry_count"] {
				let mut changed = response.clone();
				changed["result"][field] = json!(true);
				assert!(validate_output("hia_verify", &changed).is_err());
			}
			let mut missing_evidence = response.clone();
			missing_evidence["result"]["checks"][0]
				.as_object_mut()
				.unwrap()
				.remove("evidence_artifact");
			assert!(validate_output("hia_verify", &missing_evidence).is_err());
		}
	}
}

#[test]
fn combined_catalog_preserves_leaf_and_arm_proof_routes_without_merging_authority() {
	if C703_CONTRACT_SELECTED {
		let verify = output_schema("hia_verify");
		let branches = verify["properties"]["result"]["properties"]["checks"]["items"]
			["properties"]["checker"]["oneOf"]
			.as_array()
			.unwrap();
		assert_eq!(branches.len(), 2);
		for (index, branch) in branches.iter().enumerate() {
			let methods = branch["properties"]["method"]["enum"].as_array().unwrap();
			assert_eq!(
				methods
					.iter()
					.filter(|method| method.as_str()
						== Some("independent_selfhost_scalar_shared_validation"))
					.count(),
				1
			);
			let mut response = scoped_verification_response();
			let checker = &mut response["result"]["checks"][0]["checker"];
			if index == 1 {
				checker.as_object_mut().unwrap().remove("python");
				checker["native"] =
					json!({"profile":"native-scalar", "image_sha256":"c".repeat(64)});
			}
			checker["method"] = json!("independent_selfhost_scalar_shared_validation");
			validate_output("hia_verify", &response).unwrap();
			for unsupported in [
				"independent_selfhost_scalar_leaf_validation",
				"arm64-scalar-supplied-object-smt-v1",
			] {
				assert!(!methods
					.iter()
					.any(|method| method.as_str() == Some(unsupported)));
				let mut changed = response.clone();
				changed["result"]["checks"][0]["checker"]["method"] = json!(unsupported);
				assert!(
					validate_output("hia_verify", &changed).is_err(),
					"{index}/{unsupported}"
				);
			}
		}
		let emit = input_schema("hia_emit");
		let choices = emit["properties"]["codegen"]["oneOf"].as_array().unwrap();
		let kinds: Vec<_> = choices
			.iter()
			.map(|choice| choice["properties"]["kind"]["const"].as_str().unwrap())
			.collect();
		assert_eq!(kinds, ["canonical", "agent_plan"]);
		assert_eq!(
			choices[1]["required"],
			json!(["kind", "plan_profile", "plan", "verification_receipt"])
		);
		assert!(choices
			.iter()
			.all(|choice| choice["additionalProperties"] == false));
		let mut request = json!({
			"catalog_sha256":catalog_sha256(), "context":profile(),
			"request_key":"selected-codegen", "candidate":reference(),
			"backend_profile":profile(), "output_kind":"object", "verification_receipts":[],
			"codegen":{"kind":"canonical", "lowering_profile":profile()}
		});
		validate_input("hia_emit", &request).unwrap();
		request["codegen"] = json!({
			"kind":"agent_plan", "plan_profile":profile(), "plan":reference(),
			"verification_receipt":reference()
		});
		validate_input("hia_emit", &request).unwrap();
		request["codegen"]
			.as_object_mut()
			.unwrap()
			.remove("verification_receipt");
		assert!(validate_input("hia_emit", &request).is_err());
		request["codegen"] = json!({
			"kind":"explicit_scalar_leaf", "plan_profile":profile(), "plan":reference()
		});
		assert!(validate_input("hia_emit", &request).is_err());
	} else {
		let verify = output_schema("hia_verify");
		let methods = verify["properties"]["result"]["properties"]["checks"]["items"]["properties"]
			["checker"]["properties"]["method"]["enum"]
			.as_array()
			.unwrap();
		for expected in [
			"independent_selfhost_scalar_shared_validation",
			"independent_selfhost_scalar_leaf_validation",
			"arm64-scalar-supplied-object-smt-v1",
		] {
			assert_eq!(
				methods
					.iter()
					.filter(|method| method.as_str() == Some(expected))
					.count(),
				1
			);
		}
		let emit = input_schema("hia_emit");
		let choices = emit["properties"]["codegen"]["oneOf"].as_array().unwrap();
		let kinds: Vec<_> = choices
			.iter()
			.map(|choice| choice["properties"]["kind"]["const"].as_str().unwrap())
			.collect();
		assert_eq!(kinds, ["canonical", "agent_plan", "explicit_scalar_leaf"]);
		let leaf = &choices[2];
		assert_eq!(leaf["required"], json!(["kind", "plan_profile", "plan"]));
		assert_eq!(leaf["additionalProperties"], false);
		assert!(leaf["properties"].get("verification_receipt").is_none());
	}
}

#[test]
fn hia_build_contract_exact_catalog_and_descriptions_are_fixed_at_build_time() {
	let default = include_bytes!("hia_tool_catalog.json");
	let c703 = include_bytes!("hia_tool_catalog_c703_native_v1.json");
	assert_eq!(
		sha256(default),
		"597fcaee0ba4b2581a6c756fdb13f629cdc1e8b88a91ec759d8c6e9923e34b83"
	);
	assert_eq!(
		sha256(c703),
		"5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68"
	);
	let selected: &[u8] = if C703_CONTRACT_SELECTED {
		c703
	} else {
		default
	};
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
fn hia_build_contract_workspace_formats_are_closed_to_the_selected_catalog() {
	for format in [
		"hia-asm.v1",
		"core-json",
		"typed-workspace-json.v3",
		"typed-workspace-json.v6",
		"typed-workspace-json.v7",
		"core-workspace-json.v1",
	] {
		let request = json!({"catalog_sha256":catalog_sha256(),"context":profile(),"request_key":"workspace",
			"change":{"kind":"import","format":format,"source":reference()}});
		let admitted = matches!(format, "hia-asm.v1" | "core-json")
			|| (!C703_CONTRACT_SELECTED && format == "core-workspace-json.v1")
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
	for field in ["contract_profile", "build_contract_profile", "catalog_path"] {
		let mut request = json!({"section":"manifest"});
		request[field] = json!("c703-native-v1");
		assert!(validate_input("hia_describe", &request).is_err(), "{field}");
	}
}

#[test]
fn hia_build_contract_native_checker_is_distinct_from_python_or_unscoped_claims() {
	let mut response = scoped_verification_response();
	validate_output("hia_verify", &response).unwrap();
	let checker = &mut response["result"]["checks"][0]["checker"];
	checker.as_object_mut().unwrap().remove("python");
	checker["native"] = json!({"profile":"hia.native.worker.v1","image_sha256":"d".repeat(64)});
	assert_eq!(
		validate_output("hia_verify", &response).is_ok(),
		C703_CONTRACT_SELECTED
	);
	response["result"]["checks"][0]["global_safety_proved"] = json!(true);
	assert!(validate_output("hia_verify", &response).is_err());
}

#[test]
fn hia_build_contract_leaf_plan_is_not_inferred_by_the_c703_catalog() {
	let request = json!({"catalog_sha256":catalog_sha256(),"context":profile(),"request_key":"leaf",
		"candidate":reference(),"backend_profile":profile(),"output_kind":"shared",
		"codegen":{"kind":"explicit_scalar_leaf","plan_profile":profile(),"plan":reference()},
		"verification_receipts":[]});
	assert_eq!(
		validate_input("hia_emit", &request).is_ok(),
		!C703_CONTRACT_SELECTED
	);
}

#[test]
fn typed_workspace_formats_keep_owner_selection_out_of_the_caller_schema() {
	let candidate = json!({
		"catalog_sha256":"a".repeat(64), "request_key":"workspace-candidate",
		"context":profile(),
		"change":{"kind":"import", "format":"core-workspace-json.v1", "source":reference()}
	});
	let mut ordinary = candidate.clone();
	ordinary["change"]["format"] = json!("core-json");
	validate_input("hia_candidate", &ordinary).unwrap();
	assert_eq!(
		validate_input("hia_candidate", &candidate).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let caller_baseline = if C703_CONTRACT_SELECTED {
		&ordinary
	} else {
		&candidate
	};
	for field in [
		"typed_scalar_workspace_profile",
		"typed_scalar_workspace_graph_manifest",
		"typed_scalar_workspace_graph_manifest_sha256",
		"typed_scalar_workspace_object_manifest",
		"typed_scalar_workspace_object_manifest_sha256",
		"typed_scalar_workspace_linker_manifest",
		"typed_scalar_workspace_linker_manifest_sha256",
	] {
		let mut outer = caller_baseline.clone();
		outer[field] = json!("/caller/cannot/select");
		assert!(validate_input("hia_candidate", &outer).is_err(), "{field}");
		let mut nested = caller_baseline.clone();
		nested["change"][field] = json!("/caller/cannot/select");
		assert!(validate_input("hia_candidate", &nested).is_err(), "{field}");
	}
	for format in ["hia-asm.v1", "core-json"] {
		let mut old = candidate.clone();
		old["change"]["format"] = json!(format);
		validate_input("hia_candidate", &old).unwrap();
	}
	let mut invented = candidate.clone();
	invented["change"]["format"] = json!("core-workspace-json.v2");
	assert!(validate_input("hia_candidate", &invented).is_err());
	let emit = json!({
		"catalog_sha256":"a".repeat(64), "request_key":"workspace-emit",
		"context":profile(), "candidate":reference(), "backend_profile":profile(),
		"output_kind":"executable",
		"codegen":{"kind":"canonical", "lowering_profile":profile()},
		"verification_receipts":[reference()]
	});
	let mut ordinary_emit = emit.clone();
	ordinary_emit["output_kind"] = json!("object");
	validate_input("hia_emit", &ordinary_emit).unwrap();
	assert_eq!(
		validate_input("hia_emit", &emit).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let emit_baseline = if C703_CONTRACT_SELECTED {
		&ordinary_emit
	} else {
		&emit
	};
	for field in ["objects", "linker", "compiler_sha256", "executable"] {
		let mut arbitrary = emit_baseline.clone();
		arbitrary[field] = json!("/caller/cannot/supply");
		assert!(validate_input("hia_emit", &arbitrary).is_err(), "{field}");
	}
	assert_eq!(TOOLS.len(), 11);
}

/// Wire-schema fixtures only; no graph, module object, linker or ELF is executed.
#[test]
fn typed_workspace_result_contract_is_unexecuted_elf_or_core_admission_only() {
	let emit = json!({
		"contract_version":CONTRACT_VERSION, "request_id":"typed-emission", "status":"completed",
		"result":{
			"candidate":reference(), "native_artifact":reference(), "build_receipt":reference(),
			"backend_profile":profile(), "target_profile":profile(),
			"typed_scalar_workspace_profile":"hepta.hia.agent.typed-scalar-workspace-elf.v1",
			"target_triple":"x86_64-unknown-linux-gnu", "object_format":"elf",
			"codegen_backend":"hia-native-typed-modules",
			"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":true,
			"native_execution_observed":false, "adopted":false
		}
	});
	let mut ordinary_emit = emit.clone();
	for field in [
		"typed_scalar_workspace_profile",
		"target_triple",
		"object_format",
	] {
		ordinary_emit["result"]
			.as_object_mut()
			.unwrap()
			.remove(field);
	}
	ordinary_emit["result"]["codegen_backend"] = json!("hia-direct");
	ordinary_emit["result"]["linker_used"] = json!(false);
	validate_output("hia_emit", &ordinary_emit).unwrap();
	let ordinary_core = scoped_verification_response();
	validate_output("hia_verify", &ordinary_core).unwrap();
	let mut core = ordinary_core.clone();
	core["result"]["typed_scalar_workspace_profile"] =
		json!("hepta.hia.agent.typed-scalar-workspace-elf.v1");
	core["result"]["target_triple"] = json!("x86_64-unknown-linux-gnu");
	core["result"]["object_format"] = json!("elf");
	if C703_CONTRACT_SELECTED {
		assert!(validate_output("hia_emit", &emit).is_err());
		assert!(validate_output("hia_verify", &core).is_err());
		for (tool, original) in [("hia_emit", ordinary_emit), ("hia_verify", ordinary_core)] {
			let mut injected = original;
			injected["result"]["typed_scalar_workspace_profile"] =
				json!("hepta.hia.agent.typed-scalar-workspace-elf.v1");
			assert!(validate_output(tool, &injected).is_err(), "{tool}");
		}
		return;
	}
	validate_output("hia_emit", &emit).unwrap();
	validate_output("hia_verify", &core).unwrap();
	for (tool, original) in [("hia_emit", &emit), ("hia_verify", &core)] {
		for field in [
			"typed_scalar_workspace_profile",
			"target_triple",
			"object_format",
		] {
			let mut missing = original.clone();
			missing["result"].as_object_mut().unwrap().remove(field);
			assert!(validate_output(tool, &missing).is_err(), "{tool} {field}");
		}
		for (field, value) in [
			(
				"typed_scalar_workspace_profile",
				json!("hepta.hia.agent.typed-scalar-workspace-elf.v2"),
			),
			("target_triple", json!("aarch64-linux-android")),
			("object_format", json!("ELF64")),
			(
				"hosted_scalar_object_owner_profile",
				json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3"),
			),
			(
				"selfhost_delivery_profile",
				json!("selfhost-scalar-shared-v1"),
			),
		] {
			let mut changed = original.clone();
			changed["result"][field] = value;
			assert!(validate_output(tool, &changed).is_err(), "{tool} {field}");
		}
	}
	for (field, value) in [
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(false)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
	] {
		let mut changed = emit.clone();
		changed["result"][field] = value;
		assert!(validate_output("hia_emit", &changed).is_err(), "{field}");
	}
	for claim in [
		"encoding_check",
		"behavior_equivalence",
		"lowering_refinement",
	] {
		let mut changed = core.clone();
		changed["result"]["checks"][0]["claim"] = json!(claim);
		changed["result"]["checks"][0]["property"]["id"] = json!(claim);
		assert!(validate_output("hia_verify", &changed).is_err(), "{claim}");
	}
	let mut extra = core.clone();
	let second = extra["result"]["checks"][0].clone();
	extra["result"]["checks"]
		.as_array_mut()
		.unwrap()
		.push(second);
	assert!(validate_output("hia_verify", &extra).is_err());
}

#[test]
fn resource_workspace_formats_keep_owner_selection_out_of_the_caller_schema() {
	let candidate = json!({
		"catalog_sha256":"a".repeat(64), "request_key":"workspace-candidate",
		"context":profile(),
		"change":{"kind":"import", "format":"core-workspace-json.v1", "source":reference()}
	});
	let mut ordinary = candidate.clone();
	ordinary["change"]["format"] = json!("core-json");
	validate_input("hia_candidate", &ordinary).unwrap();
	assert_eq!(
		validate_input("hia_candidate", &candidate).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let caller_baseline = if C703_CONTRACT_SELECTED {
		&ordinary
	} else {
		&candidate
	};
	for field in [
		"resource_workspace_profile",
		"resource_workspace_graph_manifest",
		"resource_workspace_graph_manifest_sha256",
		"resource_workspace_object_manifest",
		"resource_workspace_object_manifest_sha256",
		"resource_workspace_linker_manifest",
		"resource_workspace_linker_manifest_sha256",
		"resource_workspace_frontend_manifest",
		"resource_workspace_frontend_manifest_sha256",
	] {
		let mut outer = caller_baseline.clone();
		outer[field] = json!("/caller/cannot/select");
		assert!(validate_input("hia_candidate", &outer).is_err(), "{field}");
		let mut nested = caller_baseline.clone();
		nested["change"][field] = json!("/caller/cannot/select");
		assert!(validate_input("hia_candidate", &nested).is_err(), "{field}");
	}
	for format in ["hia-asm.v1", "core-json"] {
		let mut old = candidate.clone();
		old["change"]["format"] = json!(format);
		validate_input("hia_candidate", &old).unwrap();
	}
	let mut invented = candidate.clone();
	invented["change"]["format"] = json!("core-workspace-json.v2");
	assert!(validate_input("hia_candidate", &invented).is_err());
	let emit = json!({
		"catalog_sha256":"a".repeat(64), "request_key":"workspace-emit",
		"context":profile(), "candidate":reference(), "backend_profile":profile(),
		"output_kind":"executable",
		"codegen":{"kind":"canonical", "lowering_profile":profile()},
		"verification_receipts":[reference()]
	});
	let mut ordinary_emit = emit.clone();
	ordinary_emit["output_kind"] = json!("object");
	validate_input("hia_emit", &ordinary_emit).unwrap();
	assert_eq!(
		validate_input("hia_emit", &emit).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let emit_baseline = if C703_CONTRACT_SELECTED {
		&ordinary_emit
	} else {
		&emit
	};
	for field in ["objects", "linker", "compiler_sha256", "executable"] {
		let mut arbitrary = emit_baseline.clone();
		arbitrary[field] = json!("/caller/cannot/supply");
		assert!(validate_input("hia_emit", &arbitrary).is_err(), "{field}");
	}
	assert_eq!(TOOLS.len(), 11);
}

/// Wire-schema fixtures only; no graph, module object, linker or ELF is executed.
#[test]
fn resource_workspace_result_contract_is_unexecuted_elf_or_core_admission_only() {
	let emit = json!({
		"contract_version":CONTRACT_VERSION, "request_id":"typed-emission", "status":"completed",
		"result":{
			"candidate":reference(), "native_artifact":reference(), "build_receipt":reference(),
			"backend_profile":profile(), "target_profile":profile(),
			"resource_workspace_profile":"hepta.hia.agent.resource-workspace-elf.v1",
			"target_triple":"x86_64-unknown-linux-gnu", "object_format":"elf",
			"codegen_backend":"hia-native-resource-modules",
			"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":true,
			"native_execution_observed":false, "adopted":false
		}
	});
	assert_eq!(
		validate_output("hia_emit", &emit).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let mut core = scoped_verification_response();
	core["result"]["resource_workspace_profile"] =
		json!("hepta.hia.agent.resource-workspace-elf.v1");
	core["result"]["target_triple"] = json!("x86_64-unknown-linux-gnu");
	core["result"]["object_format"] = json!("elf");
	assert_eq!(
		validate_output("hia_verify", &core).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	for (tool, original) in [("hia_emit", &emit), ("hia_verify", &core)] {
		for field in [
			"resource_workspace_profile",
			"target_triple",
			"object_format",
		] {
			let mut missing = original.clone();
			missing["result"].as_object_mut().unwrap().remove(field);
			assert!(validate_output(tool, &missing).is_err(), "{tool} {field}");
		}
		for (field, value) in [
			(
				"resource_workspace_profile",
				json!("hepta.hia.agent.resource-workspace-elf.v2"),
			),
			("target_triple", json!("aarch64-linux-android")),
			("object_format", json!("ELF64")),
			(
				"typed_scalar_workspace_profile",
				json!("hepta.hia.agent.typed-scalar-workspace-elf.v1"),
			),
			(
				"hosted_scalar_object_owner_profile",
				json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3"),
			),
			(
				"selfhost_delivery_profile",
				json!("selfhost-scalar-shared-v1"),
			),
		] {
			let mut changed = original.clone();
			changed["result"][field] = value;
			assert!(validate_output(tool, &changed).is_err(), "{tool} {field}");
		}
	}
	for (field, value) in [
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(false)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
	] {
		let mut changed = emit.clone();
		changed["result"][field] = value;
		assert!(validate_output("hia_emit", &changed).is_err(), "{field}");
	}
	for claim in [
		"encoding_check",
		"behavior_equivalence",
		"lowering_refinement",
	] {
		let mut changed = core.clone();
		changed["result"]["checks"][0]["claim"] = json!(claim);
		changed["result"]["checks"][0]["property"]["id"] = json!(claim);
		assert!(validate_output("hia_verify", &changed).is_err(), "{claim}");
	}
	let mut extra = core.clone();
	let second = extra["result"]["checks"][0].clone();
	extra["result"]["checks"]
		.as_array_mut()
		.unwrap()
		.push(second);
	assert!(validate_output("hia_verify", &extra).is_err());
}

#[test]
fn compiler_owned_source_formats_keep_owner_selection_out_of_the_caller_schema() {
	let candidate = json!({
		"catalog_sha256":"a".repeat(64), "request_key":"workspace-candidate",
		"context":profile(),
		"change":{"kind":"import", "format":"core-workspace-json.v1", "source":reference()}
	});
	let mut ordinary = candidate.clone();
	ordinary["change"]["format"] = json!("core-json");
	validate_input("hia_candidate", &ordinary).unwrap();
	assert_eq!(
		validate_input("hia_candidate", &candidate).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let caller_baseline = if C703_CONTRACT_SELECTED {
		&ordinary
	} else {
		&candidate
	};
	for field in [
		"compiler_owned_source_profile",
		"compiler_owned_source_root",
		"compiler_owned_source_graph_manifest",
		"compiler_owned_source_graph_manifest_sha256",
		"compiler_owned_source_object_manifest",
		"compiler_owned_source_object_manifest_sha256",
		"compiler_owned_source_linker_manifest",
		"compiler_owned_source_linker_manifest_sha256",
		"compiler_owned_source_frontend_manifest",
		"compiler_owned_source_frontend_manifest_sha256",
	] {
		let mut outer = caller_baseline.clone();
		outer[field] = json!("/caller/cannot/select");
		assert!(validate_input("hia_candidate", &outer).is_err(), "{field}");
		let mut nested = caller_baseline.clone();
		nested["change"][field] = json!("/caller/cannot/select");
		assert!(validate_input("hia_candidate", &nested).is_err(), "{field}");
	}
	for format in ["hia-asm.v1", "core-json"] {
		let mut old = candidate.clone();
		old["change"]["format"] = json!(format);
		validate_input("hia_candidate", &old).unwrap();
	}
	let mut invented = candidate.clone();
	invented["change"]["format"] = json!("core-workspace-json.v2");
	assert!(validate_input("hia_candidate", &invented).is_err());
	let emit = json!({
		"catalog_sha256":"a".repeat(64), "request_key":"workspace-emit",
		"context":profile(), "candidate":reference(), "backend_profile":profile(),
		"output_kind":"executable",
		"codegen":{"kind":"canonical", "lowering_profile":profile()},
		"verification_receipts":[reference()]
	});
	let mut ordinary_emit = emit.clone();
	ordinary_emit["output_kind"] = json!("object");
	validate_input("hia_emit", &ordinary_emit).unwrap();
	assert_eq!(
		validate_input("hia_emit", &emit).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let emit_baseline = if C703_CONTRACT_SELECTED {
		&ordinary_emit
	} else {
		&emit
	};
	for field in ["objects", "linker", "compiler_sha256", "executable"] {
		let mut arbitrary = emit_baseline.clone();
		arbitrary[field] = json!("/caller/cannot/supply");
		assert!(validate_input("hia_emit", &arbitrary).is_err(), "{field}");
	}
	assert_eq!(TOOLS.len(), 11);
}

/// Wire-schema fixtures only; no graph, module object, linker or ELF is executed.
#[test]
fn compiler_owned_source_result_contract_is_unexecuted_elf_or_core_admission_only() {
	let emit = json!({
		"contract_version":CONTRACT_VERSION, "request_id":"compiler-source-emission", "status":"completed",
		"result":{
			"candidate":reference(), "native_artifact":reference(), "build_receipt":reference(),
			"backend_profile":profile(), "target_profile":profile(),
			"compiler_owned_source_profile":"hepta.hia.agent.compiler-owned-rww-source.v1",
			"target_triple":"x86_64-unknown-linux-gnu", "object_format":"elf",
			"codegen_backend":"hia-native-compiler-owned-source",
			"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":true,
			"native_execution_observed":false, "adopted":false
		}
	});
	assert_eq!(
		validate_output("hia_emit", &emit).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	let mut core = scoped_verification_response();
	core["result"]["compiler_owned_source_profile"] =
		json!("hepta.hia.agent.compiler-owned-rww-source.v1");
	core["result"]["target_triple"] = json!("x86_64-unknown-linux-gnu");
	core["result"]["object_format"] = json!("elf");
	assert_eq!(
		validate_output("hia_verify", &core).is_ok(),
		!C703_CONTRACT_SELECTED
	);
	for (tool, original) in [("hia_emit", &emit), ("hia_verify", &core)] {
		for field in [
			"compiler_owned_source_profile",
			"target_triple",
			"object_format",
		] {
			let mut missing = original.clone();
			missing["result"].as_object_mut().unwrap().remove(field);
			assert!(validate_output(tool, &missing).is_err(), "{tool} {field}");
		}
		for (field, value) in [
			(
				"compiler_owned_source_profile",
				json!("hepta.hia.agent.compiler-owned-rww-source.v2"),
			),
			("target_triple", json!("aarch64-linux-android")),
			("object_format", json!("ELF64")),
			(
				"typed_scalar_workspace_profile",
				json!("hepta.hia.agent.typed-scalar-workspace-elf.v1"),
			),
			(
				"resource_workspace_profile",
				json!("hepta.hia.agent.resource-workspace-elf.v1"),
			),
			(
				"hosted_scalar_object_owner_profile",
				json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v3"),
			),
			(
				"selfhost_delivery_profile",
				json!("selfhost-scalar-shared-v1"),
			),
		] {
			let mut changed = original.clone();
			changed["result"][field] = value;
			assert!(validate_output(tool, &changed).is_err(), "{tool} {field}");
		}
	}
	for (field, value) in [
		("codegen_backend", json!("hia-direct")),
		("linker_used", json!(false)),
		("llvm_codegen_used", json!(true)),
		("external_assembler_used", json!(true)),
		("native_execution_observed", json!(true)),
		("adopted", json!(true)),
	] {
		let mut changed = emit.clone();
		changed["result"][field] = value;
		assert!(validate_output("hia_emit", &changed).is_err(), "{field}");
	}
	for claim in [
		"encoding_check",
		"behavior_equivalence",
		"lowering_refinement",
	] {
		let mut changed = core.clone();
		changed["result"]["checks"][0]["claim"] = json!(claim);
		changed["result"]["checks"][0]["property"]["id"] = json!(claim);
		assert!(validate_output("hia_verify", &changed).is_err(), "{claim}");
	}
	let mut extra = core.clone();
	let second = extra["result"]["checks"][0].clone();
	extra["result"]["checks"]
		.as_array_mut()
		.unwrap()
		.push(second);
	assert!(validate_output("hia_verify", &extra).is_err());
}
