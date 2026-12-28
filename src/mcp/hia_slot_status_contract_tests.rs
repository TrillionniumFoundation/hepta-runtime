// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed slot-observation schemas and immutable prior-catalogue controls.

use super::*;

fn request() -> Value {
	json!({
		"catalog_sha256":catalog_sha256(),
		"request_key":"slot-observation-1",
		"target_slot":"main"
	})
}

#[cfg(not(any(hia_c703_native_contract, hia_native_collection_contract)))]
fn response() -> Value {
	json!({
		"contract_version":CONTRACT_VERSION,
		"request_id":"slot-observation-1",
		"status":"completed",
		"result":{
			"catalog_sha256":catalog_sha256(),
			"request_key":"slot-observation-1",
			"target_slot":"main",
			"present":false,
			"current":{"generation":"0","epoch":"0"},
			"active_artifact":null,
			"context":null,
			"in_flight_leases":0,
			"snapshot_is_adoption_authority":false,
				"native_observation":{"observation_scope":"original_request","journal":null,
					"slot_ledger":null,"is_formal_proof":false,"execution_authority_granted":false}
		}
	})
}

#[test]
fn selected_catalog_admits_slot_status_only_in_the_new_default_family() {
	if ELEVEN_TOOL_CONTRACT_SELECTED {
		assert_eq!(TOOLS.len(), 11);
		assert!(!TOOLS.contains(&"hia_slot_status"));
		assert!(validate_input("hia_slot_status", &request()).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_ECBA_SHA256).is_err());
	} else {
		assert_eq!(TOOLS.len(), 12);
		assert!(TOOLS.contains(&"hia_slot_status"));
		validate_input("hia_slot_status", &request()).unwrap();
	}
}

#[cfg(not(any(hia_c703_native_contract, hia_native_collection_contract)))]
#[test]
fn old_ecba_catalog_is_exact_and_cannot_admit_the_new_observation_tool() {
	assert_eq!(RETAINED_ECBA_BYTES.len(), 330970);
	assert_eq!(sha256(RETAINED_ECBA_BYTES), RETAINED_ECBA_SHA256);
	let retained = ContractView::for_retained_owner(RETAINED_ECBA_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), RETAINED_ECBA_SHA256);
	assert!(retained.permits_typed_workspace_profiles());
	assert!(!ContractView::for_retained_owner(RETAINED_EF881_SHA256)
		.unwrap()
		.permits_typed_workspace_profiles());
	assert!(retained
		.validate_input("hia_slot_status", &request())
		.is_err());
	assert!(retained
		.validate_output("hia_slot_status", &response())
		.is_err());

	let old: Value = serde_json::from_slice(RETAINED_ECBA_BYTES).unwrap();
	// Preserve this historical delta against its exact reviewed parent.
	// The complete-pipeline contract test binds the new current extension.
	let current: Value = serde_json::from_slice(RETAINED_967184_BYTES).unwrap();
	assert_eq!(old["tools"].as_array().unwrap().len(), 11);
	let current_tools = current["tools"].as_array().unwrap();
	assert_eq!(current_tools.len(), 12);
	for previous in old["tools"].as_array().unwrap() {
		let mut actual = current_tools
			.iter()
			.find(|tool| tool["name"] == previous["name"])
			.unwrap()
			.clone();
		if previous["name"] == "hia_verify" {
			let method = "independent_scalar_call_supplied_elf_validation";
			for pointer in [
				"/outputSchema/properties/result/properties/checks/items/properties/checker/properties/method/enum",
				"/outputSchema/properties/result/allOf/0/else/properties/checks/items/properties/checker/properties/method/enum",
			] {
				let methods = actual.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
				assert_eq!(
					methods
						.iter()
						.filter(|value| value.as_str() == Some(method))
						.count(),
					1,
					"the reviewed scalar-call method must occur exactly once at {pointer}"
				);
				methods.retain(|value| value.as_str() != Some(method));
			}
		}
		assert_eq!(actual, *previous, "an existing tool definition changed");
	}
	let mut proof: Value =
		serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	proof["result"]["checks"][0]["checker"]["method"] =
		json!("independent_scalar_call_supplied_elf_validation");
	validate_output("hia_verify", &proof).unwrap();
	assert!(retained.validate_output("hia_verify", &proof).is_err());
}

#[cfg(not(any(hia_c703_native_contract, hia_native_collection_contract)))]
#[test]
fn slot_observation_requires_one_explicit_key_without_caller_authority_fields() {
	let ordinary = request();
	for field in ["catalog_sha256", "request_key", "target_slot"] {
		let mut missing = ordinary.clone();
		missing.as_object_mut().unwrap().remove(field);
		assert!(
			validate_input("hia_slot_status", &missing).is_err(),
			"{field}"
		);
	}
	for field in ["context", "host", "expected_current", "executable", "adopt"] {
		let mut extra = ordinary.clone();
		extra[field] = json!("caller-selected");
		assert!(
			validate_input("hia_slot_status", &extra).is_err(),
			"{field}"
		);
	}
	for invalid in ["", " leading", "x y"] {
		let mut changed = ordinary.clone();
		changed["request_key"] = json!(invalid);
		assert!(validate_input("hia_slot_status", &changed).is_err());
	}
}

#[cfg(not(any(hia_c703_native_contract, hia_native_collection_contract)))]
#[test]
fn slot_observation_preserves_absence_and_exact_unsigned_version_bounds() {
	let absent = response();
	validate_output("hia_slot_status", &absent).unwrap();

	let mut present = absent.clone();
	present["result"]["present"] = json!(true);
	present["result"]["active_artifact"] =
		json!({"id":"image","sha256":"a".repeat(64),"uri":"hia://artifacts/image"});
	present["result"]["context"] = json!("context-1");
	present["result"]["current"]["epoch"] = json!(u64::MAX.to_string());
	present["result"]["in_flight_leases"] = json!(u64::MAX);
	// Existence is explicit; generation zero is not an absence sentinel.
	validate_output("hia_slot_status", &present).unwrap();
	for field in ["generation", "epoch"] {
		for invalid in ["18446744073709551616", "-1", "01", ""] {
			let mut changed = present.clone();
			changed["result"]["current"][field] = json!(invalid);
			assert!(
				validate_output("hia_slot_status", &changed).is_err(),
				"{field} {invalid}"
			);
		}
	}
	for invalid in [
		json!(-1),
		json!(1.5),
		json!(18446744073709551616.0),
		json!(true),
	] {
		let mut changed = present.clone();
		changed["result"]["in_flight_leases"] = invalid;
		assert!(validate_output("hia_slot_status", &changed).is_err());
	}
	for (field, value) in [
		("current", json!({"generation":"1","epoch":"0"})),
		(
			"active_artifact",
			present["result"]["active_artifact"].clone(),
		),
		("context", json!("context-1")),
		("in_flight_leases", json!(1)),
		("snapshot_is_adoption_authority", json!(true)),
	] {
		let mut changed = absent.clone();
		changed["result"][field] = value;
		assert!(
			validate_output("hia_slot_status", &changed).is_err(),
			"{field}"
		);
	}
}

#[cfg(not(any(hia_c703_native_contract, hia_native_collection_contract)))]
#[test]
fn native_slot_provenance_is_closed_and_cannot_claim_new_execution_or_proof_authority() {
	let mut ordinary = response();
	ordinary["result"]["native_observation"]["journal"] = json!({
		"schema":"hepta.hia.agent-journal-native.v2",
		"manifest_sha256":"1".repeat(64),"source_sha256":"2".repeat(64),
		"image_sha256":"3".repeat(64),"tool_ordinal":13,"stage":5,"action":1,
		"state_sha256":"4".repeat(64),"request_digest":"5".repeat(64)
	});
	ordinary["result"]["native_observation"]["slot_ledger"] = json!({
		"schema":"hepta.hia.slot-ledger-native.v1",
		"manifest_sha256":"6".repeat(64),"source_sha256":"7".repeat(64),
		"image_sha256":"8".repeat(64),"opcode":2,"receipt_sha256":"9".repeat(64)
	});
	validate_output("hia_slot_status", &ordinary).unwrap();
	for (field, value) in [
		("observation_scope", json!("fresh_execution")),
		("is_formal_proof", json!(true)),
		("execution_authority_granted", json!(true)),
		("unknown_component", json!({})),
	] {
		let mut changed = ordinary.clone();
		changed["result"]["native_observation"][field] = value;
		assert!(
			validate_output("hia_slot_status", &changed).is_err(),
			"{field}"
		);
	}
	for (component, field, value) in [
		("journal", "tool_ordinal", json!(12)),
		("journal", "stage", json!(8)),
		("journal", "action", json!(2)),
		("journal", "manifest_sha256", json!("a".repeat(63))),
		("slot_ledger", "opcode", json!(13)),
		("slot_ledger", "receipt_sha256", json!("G".repeat(64))),
	] {
		let mut changed = ordinary.clone();
		changed["result"]["native_observation"][component][field] = value;
		assert!(
			validate_output("hia_slot_status", &changed).is_err(),
			"{component}.{field}"
		);
	}
}
