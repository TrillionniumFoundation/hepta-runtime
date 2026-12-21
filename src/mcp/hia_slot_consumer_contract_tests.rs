// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact consumer wire and historical contract controls. No Worker is executed.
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
fn slot_consumer_current_and_historical_build_families_remain_closed() {
	for tool in ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"] {
		assert_eq!(TOOLS.contains(&tool), !C703_CONTRACT_SELECTED);
		assert_eq!(
			validate_input(tool, &request(tool)).is_ok(),
			!C703_CONTRACT_SELECTED
		);
	}
	if C703_CONTRACT_SELECTED {
		assert_eq!(TOOLS.len(), 11);
		assert!(ContractView::for_retained_owner(RETAINED_EBE_SHA256).is_err());
	} else {
		assert_eq!(TOOLS.len(), 15);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_catalog_preserves_all_prior_bytes_and_abi_tool_order() {
	// This build profile extends the exact retained 6b6800 default catalogue.
	// The current default has a separately reviewed verify input representation.
	let default = include_bytes!("hia_tool_catalog_retained_6b6800_v1.json");
	assert_eq!(default.len(), 451039);
	assert_eq!(
		sha256(default),
		"6b6800f9033d8f1e54438b241be86f747f9cb2597258a14fbc478f0eec5b5e18"
	);
	let old: Value = serde_json::from_slice(default).unwrap();
	let current: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	assert_eq!(
		&current["tools"].as_array().unwrap()[..12],
		old["tools"].as_array().unwrap().as_slice()
	);
	let marker = b",\n    {\n      \"name\": \"hia_slot_acquire\"";
	let at = CATALOG_BYTES
		.windows(marker.len())
		.position(|window| window == marker)
		.unwrap();
	assert_eq!(at, default.len() - b"\n  ]\n}\n".len());
	assert_eq!(&CATALOG_BYTES[..at], &default[..at]);
	assert_eq!(
		sha256(&CATALOG_BYTES[..at]),
		"012df1d66877687a3f3281737979b0c9553ef6bf843a97eec7e22a4682691475"
	);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_old_owner_view_keeps_old_capabilities_without_new_tools() {
	let retained = ContractView::for_retained_owner(RETAINED_EBE_SHA256).unwrap();
	assert!(!retained.is_current());
	assert!(retained.permits_typed_workspace_profiles());
	assert!(retained.permits_scalar_call_profiles());
	assert_eq!(retained.catalog().tools.len(), 12);
	retained
		.validate_input(
			"hia_slot_status",
			&json!({
				"catalog_sha256":RETAINED_EBE_SHA256,"request_key":"old-status","target_slot":"main"
			}),
		)
		.unwrap();
	for tool in ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"] {
		assert!(retained.validate_input(tool, &request(tool)).is_err());
	}
	for old in [
		RETAINED_EF881_SHA256,
		RETAINED_ECBA_SHA256,
		RETAINED_967184_SHA256,
		RETAINED_4A5_SHA256,
	] {
		let old = ContractView::for_retained_owner(old).unwrap();
		assert!(!old.permits_scalar_call_profiles());
		assert!(old
			.validate_input("hia_slot_invoke", &request("hia_slot_invoke"))
			.is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_wire_refuses_missing_version_and_foreign_authority() {
	for tool in ["hia_slot_acquire", "hia_slot_invoke", "hia_slot_release"] {
		let valid = request(tool);
		validate_input(tool, &valid).unwrap();
		for field in ["catalog_sha256", "request_key", "consumer_schema"] {
			let mut changed = valid.clone();
			changed.as_object_mut().unwrap().remove(field);
			assert!(
				validate_input(tool, &changed).is_err(),
				"{tool} missing {field}"
			);
		}
		for field in [
			"worker",
			"executable",
			"path",
			"native_address",
			"proof_override",
		] {
			let mut changed = valid.clone();
			changed[field] = json!("caller-authority");
			assert!(
				validate_input(tool, &changed).is_err(),
				"{tool} injected {field}"
			);
		}
		let mut changed = valid;
		changed["consumer_schema"] = json!("hepta.hia.slot-consumer.v2");
		assert!(validate_input(tool, &changed).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_snapshots_have_closed_canonical_byte_shapes() {
	for snapshot in [
		json!({"address":"1234","byte_length":4}),
		json!({"path":"/input"}),
		json!({"bytes_hex":"AB"}),
		json!({"bytes_hex":"0"}),
		json!({"byte_length":1048577,"fill_byte":0}),
		json!({"byte_length":1,"fill_byte":256}),
		json!({"bytes_hex":"","extra":0}),
	] {
		let mut value = request("hia_slot_invoke");
		value["arguments"][0] = snapshot;
		assert!(validate_input("hia_slot_invoke", &value).is_err());
	}
	let mut value = request("hia_slot_invoke");
	value["arguments"] = json!([]);
	assert!(validate_input("hia_slot_invoke", &value).is_err());
	value["arguments"] = json!(vec![json!({"bytes_hex":""}); 9]);
	assert!(validate_input("hia_slot_invoke", &value).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_small_checkpoint_window_fits_original_cap_and_full_megabyte_does_not() {
	assert_eq!(MAX_WORKER_BYTES, 512 * 1024);
	let mut value = request("hia_slot_invoke");
	value["arguments"] = json!([
		{"bytes_hex":"00".repeat(64 + 32 * 1024)},
		{"bytes_hex":"00".repeat(64 * 1024)},
		{"bytes_hex":"00".repeat(64)}
	]);
	validate_input("hia_slot_invoke", &value).unwrap();
	assert!(serde_json::to_vec(&value).unwrap().len() < MAX_WORKER_BYTES / 2);
	value["arguments"][1] = json!({"bytes_hex":"00".repeat(1024 * 1024)});
	assert!(validate_input("hia_slot_invoke", &value).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn slot_consumer_historical_catalog_initialization_cannot_change_current_router() {
	let before = catalog_sha256();
	for digest in [
		RETAINED_EF881_SHA256,
		RETAINED_ECBA_SHA256,
		RETAINED_967184_SHA256,
		RETAINED_4A5_SHA256,
		RETAINED_EBE_SHA256,
	] {
		let view = ContractView::for_retained_owner(digest).unwrap();
		view.validate_input("hia_describe", &json!({"section":"manifest"}))
			.unwrap();
		assert_eq!(view.sha256(), digest);
	}
	assert_eq!(catalog_sha256(), before);
	assert_eq!(TOOLS.len(), 15);
	validate_input("hia_slot_acquire", &request("hia_slot_acquire")).unwrap();
}
