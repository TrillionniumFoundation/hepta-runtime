// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact schema-transition controls; these do not execute a proof or a Worker.

use super::*;

const METHOD: &str = "independent_scalar_call_core_equivalence";
const CHECKER: &str = "hepta.hia_scalar_call_equivalence.validate_equivalence";

fn method_guard() -> Value {
	json!([{
		"if":{"properties":{"checker":{"properties":{"method":{"const":METHOD}}}}},
		"then":{"properties":{
			"claim":{"const":"behavior_equivalence"},
			"property":{"properties":{"id":{"const":"behavior_equivalence"}}},
			"subject":{"properties":{
				"kind":{"const":"core"},
				"base_program":{"type":"object","properties":{
					"id":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"},
					"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
					"uri":{"type":"string","pattern":"^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$"}
				},"required":["id","sha256","uri"],"additionalProperties":false},
				"base_core_sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"}
			}},
			"checker":{"properties":{"name":{"const":CHECKER}}}
		}}
	}])
}

#[test]
fn current_core_equivalence_recovers_the_complete_ebe_catalog() {
	assert_eq!(RETAINED_EBE_BYTES.len(), 440719);
	assert_eq!(sha256(RETAINED_EBE_BYTES), RETAINED_EBE_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_EBE_BYTES).unwrap();
	let mut restored: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	assert_eq!(restored["tools"].as_array().unwrap().len(), 12);
	let tool = restored["tools"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.find(|tool| tool["name"] == "hia_verify")
		.unwrap();
	for pointer in [
		"/outputSchema/properties/result",
		"/outputSchema/properties/result/allOf/0/else",
		"/outputSchema/properties/result/allOf/0/else/allOf/0/else",
	] {
		let item = &mut tool.pointer_mut(pointer).unwrap()["properties"]["checks"]["items"];
		assert_eq!(
			item.as_object_mut().unwrap().remove("allOf"),
			Some(method_guard())
		);
		let methods = item["properties"]["checker"]["properties"]["method"]["enum"]
			.as_array_mut()
			.unwrap();
		let index = methods.iter().position(|value| value == METHOD).unwrap();
		assert_eq!(methods.iter().filter(|value| *value == METHOD).count(), 1);
		assert_eq!(
			methods[index - 1],
			"independent_scalar_call_supplied_elf_validation"
		);
		assert_eq!(
			methods[index + 1],
			"independent_selfhost_scalar_shared_validation"
		);
		methods.remove(index);
	}
	// This comparison covers every tool, input, annotation and unrelated result field.
	assert_eq!(restored, previous);
}

fn equivalence_response() -> Value {
	let mut response: Value =
		serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	let check = &mut response["result"]["checks"][0];
	check["checker"]["method"] = json!(METHOD);
	check["checker"]["name"] = json!(CHECKER);
	check["claim"] = json!("behavior_equivalence");
	check["property"]["id"] = json!("behavior_equivalence");
	check["subject"]["base_program"] = json!({
		"id":"base","sha256":"a".repeat(64),"uri":"hia://artifacts/base"
	});
	check["subject"]["base_core_sha256"] = json!("b".repeat(64));
	response
}

#[test]
fn current_core_equivalence_requires_its_exact_claim_subject_and_checker() {
	let response = equivalence_response();
	ContractView::current()
		.validate_output("hia_verify", &response)
		.unwrap();
	let retained = ContractView::for_retained_owner(RETAINED_EBE_SHA256).unwrap();
	assert!(retained.validate_output("hia_verify", &response).is_err());
	for (pointer, value) in [
		("/claim", json!("core_admission")),
		("/property/id", json!("lowering_refinement")),
		("/subject/kind", json!("native_artifact")),
		("/subject/base_program", Value::Null),
		("/subject/base_program/sha256", json!("foreign")),
		("/subject/base_program/uri", json!("file:///tmp/base")),
		("/subject/base_core_sha256", Value::Null),
		("/subject/base_core_sha256", json!("B".repeat(64))),
		("/checker/name", json!("hepta.hia_program.verify_program")),
		("/execution_authority_granted", json!(true)),
		("/global_safety_proved", json!(true)),
	] {
		let mut changed = response.clone();
		*changed["result"]["checks"][0].pointer_mut(pointer).unwrap() = value;
		assert!(
			ContractView::current()
				.validate_output("hia_verify", &changed)
				.is_err(),
			"{pointer}"
		);
	}
	let old: Value = serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	retained.validate_output("hia_verify", &old).unwrap();
	ContractView::current()
		.validate_output("hia_verify", &old)
		.unwrap();
}

#[test]
fn retained_owner_capabilities_match_the_original_catalogs() {
	for (digest, typed, complete_source, scalar_execution) in [
		(RETAINED_EF881_SHA256, false, false, false),
		(RETAINED_ECBA_SHA256, true, false, false),
		(RETAINED_967184_SHA256, true, false, false),
		(RETAINED_4A5_SHA256, true, true, false),
		(RETAINED_EBE_SHA256, true, true, true),
	] {
		let view = ContractView::for_retained_owner(digest).unwrap();
		assert!(!view.is_current());
		assert_eq!(view.sha256(), digest);
		assert_eq!(view.permits_typed_workspace_profiles(), typed);
		assert_eq!(view.permits_complete_pipeline_source(), complete_source);
		assert_eq!(view.permits_scalar_call_execution(), scalar_execution);
		assert!(view
			.validate_input(
				"hia_describe",
				&json!({
					"section":"manifest", "observation_catalog_sha256":digest
				})
			)
			.is_err());
	}
}
