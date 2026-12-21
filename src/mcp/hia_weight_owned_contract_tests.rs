// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Build-selected owned-byte extension and exact retained default authority.
use super::*;

fn artifact() -> Value {
	json!({"id":"native-item","sha256":"a".repeat(64),"uri":"hia://artifacts/native-item"})
}
fn lease() -> Value {
	json!({"id":"lease-original","slot":"main","generation":"1","artifact":artifact()})
}
fn request(tool: &str) -> Value {
	let mut value = json!({"catalog_sha256":catalog_sha256(),"request_key":"original",
		"consumer_schema":"hepta.hia.slot-consumer.v1"});
	match tool {
		"hia_slot_acquire" => {
			value["context"] = json!({"id":"context","sha256":"b".repeat(64)});
			value["target_slot"] = json!("main");
			value["expected_current"] = json!({"generation":"1","epoch":"1"});
			value["expected_artifact"] = artifact();
		}
		"hia_slot_invoke" => {
			value["context"] = json!({"id":"context","sha256":"b".repeat(64)});
			value["lease"] = lease();
			value["function"] = json!("f0");
			value["arguments"] = json!([{"bytes_hex":"00"},{"byte_length":1,"fill_byte":0},
				{"byte_length":64,"fill_byte":0}]);
		}
		"hia_slot_release" => value["lease"] = lease(),
		_ => panic!("unknown fixture tool"),
	}
	value
}

#[test]
fn weight_owned_slots_require_the_explicit_build_profile() {
	const _: () = assert!(!(C703_CONTRACT_SELECTED && WEIGHT_OWNED_CONTRACT_SELECTED));
	for tool in ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"] {
		assert_eq!(TOOLS.contains(&tool), WEIGHT_OWNED_CONTRACT_SELECTED);
		assert_eq!(
			validate_input(tool, &request(tool)).is_ok(),
			WEIGHT_OWNED_CONTRACT_SELECTED
		);
	}
	assert_eq!(
		TOOLS.len(),
		if C703_CONTRACT_SELECTED {
			11
		} else if WEIGHT_OWNED_CONTRACT_SELECTED {
			15
		} else {
			12
		}
	);
}

#[test]
fn weight_owned_extension_retains_every_original_default_tool_schema() {
	let default: Value =
		serde_json::from_slice(include_bytes!("hia_tool_catalog_retained_6b6800_v1.json")).unwrap();
	let extended: Value =
		serde_json::from_slice(include_bytes!("hia_tool_catalog_weight_owned_v1.json")).unwrap();
	let default_tools = default["tools"].as_array().unwrap();
	let extended_tools = extended["tools"].as_array().unwrap();
	assert_eq!(default_tools.len(), 12);
	assert_eq!(extended_tools.len(), 15);
	assert_eq!(default_tools.as_slice(), &extended_tools[..12]);
	for field in [
		"schema",
		"status",
		"source_scope",
		"requirements",
		"transport",
	] {
		assert_eq!(default[field], extended[field], "{field}");
	}
	assert_eq!(
		extended_tools[12..]
			.iter()
			.map(|tool| tool["name"].as_str().unwrap())
			.collect::<Vec<_>>(),
		["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"]
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_default_observation_never_grants_owned_capabilities() {
	let retained = ContractView::for_retained_owner(RETAINED_DEFAULT_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), RETAINED_DEFAULT_SHA256);
	assert_eq!(retained.catalog().tools.len(), 12);
	assert!(retained.permits_typed_workspace_profiles());
	assert!(retained.permits_complete_pipeline_profiles());
	assert!(retained.permits_scalar_call_profiles());
	retained
		.validate_input("hia_describe", &json!({"section":"manifest"}))
		.unwrap();
	for tool in ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"] {
		assert!(retained.validate_input(tool, &request(tool)).is_err());
	}
	assert!(ContractView::for_retained_owner(&catalog_sha256())
		.unwrap()
		.is_current());
}
