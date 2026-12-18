// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact current-schema extension and original-owner observation controls.
use super::*;

const SOURCE_PROFILE: &str = "hepta.hia.agent.complete-pipeline-source-object.v1";

#[test]
fn complete_pipeline_catalog_keeps_the_exact_prior_unselected_contract() {
	let previous: Value = serde_json::from_slice(RETAINED_967184_BYTES).unwrap();
	// The next scalar-call increment is checked against these exact frozen bytes
	// by hia_retained_4a5_preserves_the_original_contract.
	let current: Value = serde_json::from_slice(RETAINED_4A5_BYTES).unwrap();
	assert_eq!(sha256(RETAINED_4A5_BYTES), RETAINED_4A5_SHA256);
	assert_eq!(sha256(RETAINED_967184_BYTES), RETAINED_967184_SHA256);
	assert_eq!(previous["tools"].as_array().unwrap().len(), 12);
	assert_eq!(current["tools"].as_array().unwrap().len(), 12);
	let mut restored = current.clone();
	for tool in restored["tools"].as_array_mut().unwrap() {
		let name = tool["name"].as_str().unwrap().to_owned();
		let old = previous["tools"]
			.as_array()
			.unwrap()
			.iter()
			.find(|old| old["name"] == name)
			.unwrap();
		assert_eq!(
			tool["inputSchema"], old["inputSchema"],
			"{name} caller schema changed"
		);
		if matches!(name.as_str(), "hia_candidate" | "hia_verify" | "hia_emit") {
			assert!(tool["description"]
				.as_str()
				.unwrap()
				.strip_prefix(old["description"].as_str().unwrap())
				.is_some_and(|suffix| !suffix.is_empty()));
			tool["description"] = old["description"].clone();
		}
		if matches!(name.as_str(), "hia_verify" | "hia_emit") {
			let original = old["outputSchema"]["properties"]["result"].clone();
			let actual = tool["outputSchema"]["properties"]["result"].clone();
			let mut expected = original.clone();
			expected["properties"]["complete_pipeline_source_profile"] =
				json!({"const": SOURCE_PROFILE});
			let mut selected = json!({
				"required": ["complete_pipeline_source_profile", "target_triple", "object_format"],
				"properties": {
					"target_triple": {"const":"x86_64-unknown-linux-gnu"},
					"object_format": {"const":"elf"}
				},
				"not": {"anyOf": [
					{"required":["hosted_scalar_object_profile"]},
					{"required":["hosted_scalar_object_owner_profile"]},
					{"required":["hosted_scalar_object_proof_profile"]},
					{"required":["selfhost_delivery_profile"]},
					{"required":["typed_scalar_workspace_profile"]}
				]}
			});
			if name == "hia_emit" {
				expected["properties"]["codegen_backend"]["enum"]
					.as_array_mut()
					.unwrap()
					.push(json!("hia-native-complete-pipeline-source"));
				selected["properties"]["codegen_backend"] =
					json!({"const":"hia-native-complete-pipeline-source"});
				selected["properties"]["linker_used"] = json!({"const":false});
			} else {
				selected["properties"]["subject"] = json!({
					"type":"object", "properties":{"kind":{"const":"core"}},
					"required":["kind"], "additionalProperties":false
				});
				selected["properties"]["checks"] = json!({
					"maxItems":1, "items":{"properties":{
						"claim":{"const":"core_admission"},
						"subject":{"properties":{
							"kind":{"const":"core"}, "base_program":{"const":null},
							"base_core_sha256":{"const":null}
						}},
						"checker":{"properties":{"method":{"const":"core_admission"}}}
					}}
				});
			}
			expected["allOf"] = json!([{
				"if":{"required":["complete_pipeline_source_profile"]},
				"then":selected, "else":original
			}]);
			assert_eq!(actual, expected, "{name} source profile delta widened");
			tool["outputSchema"]["properties"]["result"] = original;
		}
		assert_eq!(*tool, *old, "{name} previous definition was not preserved");
	}
	assert_eq!(restored, previous);
}

#[test]
fn retained_967184_keeps_twelve_tool_observations_without_current_authority() {
	let retained = ContractView::for_retained_owner(RETAINED_967184_SHA256).unwrap();
	assert!(!retained.is_current());
	assert!(retained.permits_typed_workspace_profiles());
	assert_eq!(retained.sha256(), RETAINED_967184_SHA256);
	let mut request = json!({
		"catalog_sha256":RETAINED_967184_SHA256,
		"request_key":"observe-original", "target_slot":"retained-slot"
	});
	retained
		.validate_input("hia_slot_status", &request)
		.unwrap();
	request["complete_pipeline_source_profile"] = json!(SOURCE_PROFILE);
	assert!(retained
		.validate_input("hia_slot_status", &request)
		.is_err());
	let proof: Value = serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	retained.validate_output("hia_verify", &proof).unwrap();
	ContractView::current()
		.validate_output("hia_verify", &proof)
		.unwrap();
	let mut changed = proof;
	changed["result"]["complete_pipeline_source_profile"] = json!(SOURCE_PROFILE);
	assert!(retained.validate_output("hia_verify", &changed).is_err());
}
