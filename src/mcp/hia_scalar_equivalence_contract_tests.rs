// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Current Core-equivalence result shapes and exact prior-owner contract controls.

use super::*;

const METHOD: &str = "independent_scalar_call_core_equivalence";
const CHECKER: &str = "hepta.hia_scalar_call_equivalence.validate_equivalence";
const CHECK_PATHS: [&str; 3] = [
	"/outputSchema/properties/result/properties/checks/items",
	"/outputSchema/properties/result/allOf/0/else/properties/checks/items",
	"/outputSchema/properties/result/allOf/0/else/allOf/0/else/properties/checks/items",
];

fn guard() -> Value {
	json!([{
		"if":{"properties":{"checker":{"properties":{"method":{"const":METHOD}}}}},
		"then":{"properties":{
			"claim":{"const":"behavior_equivalence"},
			"property":{"properties":{"id":{"const":"behavior_equivalence"}}},
			"subject":{"properties":{
				"kind":{"const":"core"},
				"base_program":{
					"type":"object", "properties":{
						"id":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"},
						"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
						"uri":{"type":"string","pattern":"^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$"}
					},
					"required":["id","sha256","uri"],"additionalProperties":false
				},
				"base_core_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"}
			}},
			"checker":{"properties":{"name":{"const":CHECKER}}}
		}}
	}])
}

fn response() -> Value {
	// A schema fixture only; it is never submitted as an actual solver result.
	let mut result: Value =
		serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	let check = &mut result["result"]["checks"][0];
	check["claim"] = json!("behavior_equivalence");
	check["property"]["id"] = json!("behavior_equivalence");
	check["checker"]["method"] = json!(METHOD);
	check["checker"]["name"] = json!(CHECKER);
	check["subject"]["base_program"] = json!({
		"id":"baseline","sha256":"a".repeat(64),"uri":"hia://artifacts/baseline"
	});
	check["subject"]["base_core_sha256"] = json!("b".repeat(64));
	result
}

#[test]
fn default_catalog_has_only_the_reviewed_input_and_core_equivalence_result_deltas() {
	assert_eq!(RETAINED_EBE_BYTES.len(), 440719);
	assert_eq!(sha256(RETAINED_EBE_BYTES), RETAINED_EBE_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_EBE_BYTES).unwrap();
	// Pin the reviewed complete-object verify input representation before
	// restoring that one input and checking the original three result deltas.
	let default = include_bytes!("hia_tool_catalog.json");
	assert_eq!(default.len(), 474385);
	assert_eq!(
		sha256(default),
		"b62a112d2a6fb258b6b7ae46a1364ca67a037e9bdaf4718eebdee5a338db12cf"
	);
	assert_eq!(sha256(RETAINED_DEFAULT_BYTES), RETAINED_DEFAULT_SHA256);
	let retained_default: Value = serde_json::from_slice(RETAINED_DEFAULT_BYTES).unwrap();
	let retained_verify_input = retained_default["tools"]
		.as_array()
		.unwrap()
		.iter()
		.find(|tool| tool["name"] == "hia_verify")
		.unwrap()["inputSchema"]
		.clone();
	let mut restored: Value = serde_json::from_slice(default).unwrap();
	let verify = restored["tools"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.find(|tool| tool["name"] == "hia_verify")
		.unwrap();
	verify["inputSchema"] = retained_verify_input;
	for path in CHECK_PATHS {
		let item = verify.pointer_mut(path).unwrap();
		assert_eq!(item.as_object_mut().unwrap().remove("allOf"), Some(guard()));
		let methods = item["properties"]["checker"]["properties"]["method"]["enum"]
			.as_array_mut()
			.unwrap();
		assert_eq!(
			methods
				.iter()
				.filter(|method| method.as_str() == Some(METHOD))
				.count(),
			1
		);
		methods.retain(|method| method.as_str() != Some(METHOD));
	}
	// Includes all input schemas, descriptions, other result branches and metadata.
	assert_eq!(restored, previous);
}

#[test]
fn current_core_equivalence_requires_its_actual_baseline_claim_and_checker() {
	let ordinary = response();
	ContractView::current()
		.validate_output("hia_verify", &ordinary)
		.unwrap();
	for (pointer, value) in [
		("/result/checks/0/subject/base_program", Value::Null),
		("/result/checks/0/subject/base_core_sha256", Value::Null),
		("/result/checks/0/claim", json!("core_admission")),
		("/result/checks/0/property/id", json!("core_admission")),
		("/result/checks/0/subject/kind", json!("native_artifact")),
		(
			"/result/checks/0/checker/name",
			json!("hepta.hia_program.verify_program"),
		),
		("/result/checks/0/global_safety_proved", json!(true)),
		("/result/checks/0/execution_authority_granted", json!(true)),
	] {
		let mut changed = ordinary.clone();
		*changed.pointer_mut(pointer).unwrap() = value;
		assert!(
			validate_output("hia_verify", &changed).is_err(),
			"{pointer}"
		);
	}
}

#[test]
fn retained_ebe_keeps_scalar_and_pipeline_observations_without_the_new_checker() {
	let retained = ContractView::for_retained_owner(RETAINED_EBE_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), RETAINED_EBE_SHA256);
	assert!(retained.permits_typed_workspace_profiles());
	assert!(retained.permits_complete_pipeline_profiles());
	assert!(retained.permits_scalar_call_profiles());
	let original: Value =
		serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	retained.validate_output("hia_verify", &original).unwrap();
	assert!(retained.validate_output("hia_verify", &response()).is_err());
	let request = json!({"section":"manifest"});
	retained.validate_input("hia_describe", &request).unwrap();
	let mut injected = request;
	injected["observation_catalog_sha256"] = json!(RETAINED_EBE_SHA256);
	assert!(retained.validate_input("hia_describe", &injected).is_err());
	assert!(validate_input("hia_describe", &injected).is_err());
	for digest in [
		RETAINED_EF881_SHA256,
		RETAINED_ECBA_SHA256,
		RETAINED_967184_SHA256,
		RETAINED_4A5_SHA256,
	] {
		let old = ContractView::for_retained_owner(digest).unwrap();
		assert!(!old.permits_scalar_call_profiles());
		assert_eq!(
			old.permits_complete_pipeline_profiles(),
			digest == RETAINED_4A5_SHA256
		);
		assert!(old.validate_output("hia_verify", &response()).is_err());
	}
}
