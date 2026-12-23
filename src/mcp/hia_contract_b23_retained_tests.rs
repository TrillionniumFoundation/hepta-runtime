// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Current v4 output schemas and the exact b23 retained-owner contract.

use super::*;

#[test]
fn hia_b23_observation_view_is_exact_closed_and_not_an_admission_selector() {
	assert_eq!(
		sha256(include_bytes!("hia_tool_catalog_retained_b23_v1.json")),
		RETAINED_B23_SHA256
	);
	assert_eq!(
		include_bytes!("hia_tool_catalog_retained_b23_v1.json").len(),
		451356
	);
	for digest in [RETAINED_B23_SHA256.to_uppercase(), "b23".to_owned()] {
		assert!(ContractView::for_retained_owner(&digest).is_err());
	}
	assert!(ContractView::for_legacy_observation(RETAINED_B23_SHA256).is_err());
	#[cfg(hia_c703_native_contract)]
	assert!(ContractView::for_retained_owner(RETAINED_B23_SHA256).is_err());
	#[cfg(not(hia_c703_native_contract))]
	{
		let original = ContractView::for_retained_owner(RETAINED_B23_SHA256).unwrap();
		assert!(!original.is_current());
		assert_eq!(original.sha256(), RETAINED_B23_SHA256);
		assert!(original.permits_typed_workspace_profiles());
		assert!(original.permits_complete_pipeline_profiles());
		assert!(original.permits_scalar_call_profiles());
		assert_eq!(original.catalog().tools.len(), 12);
		assert_eq!(
			catalog_sha256(),
			"12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd"
		);
		let mut caller = json!({"section":"manifest"});
		for view in [original, ContractView::current()] {
			view.validate_input("hia_describe", &caller).unwrap();
		}
		caller["observation_catalog_sha256"] = json!(RETAINED_B23_SHA256);
		for view in [original, ContractView::current()] {
			assert!(view.validate_input("hia_describe", &caller).is_err());
		}
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_b23_full_catalog_is_recovered_by_only_six_output_enum_extensions() {
	let original: Value = serde_json::from_slice(RETAINED_B23_BYTES).unwrap();
	// Preserve this historical six-enum transition on its complete original 676 bytes.
	let mut current: Value = serde_json::from_slice(RETAINED_676_BYTES).unwrap();
	let old_tools = original["tools"].as_array().unwrap();
	let current_tools = current["tools"].as_array_mut().unwrap();
	assert_eq!(current_tools.len(), 12);
	assert_eq!(old_tools.len(), 12);
	let paths = [
		"/outputSchema/properties/result/properties/hosted_scalar_object_owner_profile/enum",
		"/outputSchema/properties/result/allOf/0/else/properties/hosted_scalar_object_owner_profile/enum",
		"/outputSchema/properties/result/allOf/0/else/allOf/0/else/properties/hosted_scalar_object_owner_profile/enum",
	];
	let mut restored = 0;
	for (tool, old) in current_tools.iter_mut().zip(old_tools) {
		assert_eq!(tool["name"], old["name"]);
		assert_eq!(tool["inputSchema"], old["inputSchema"]);
		if matches!(tool["name"].as_str(), Some("hia_emit" | "hia_verify")) {
			for path in paths {
				let profiles = tool.pointer_mut(path).unwrap().as_array_mut().unwrap();
				assert_eq!(profiles.len(), 4);
				assert_eq!(
					profiles.pop().unwrap(),
					json!("hepta.hia.program.arm64-scalar-hia-lowering-object.v4")
				);
				assert_eq!(Value::Array(profiles.clone()), *old.pointer(path).unwrap());
				restored += 1;
			}
		}
	}
	assert_eq!(restored, 6);
	assert_eq!(current, original);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_b23_old_results_keep_their_own_versioned_owner_boundary() {
	let retained = ContractView::for_retained_owner(RETAINED_B23_SHA256).unwrap();
	let current = ContractView::current();
	for (profile, target, format) in [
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
		for version in 1..=5 {
			let reference = json!({"id":"item", "sha256":"a".repeat(64),
				"uri":"hia://artifacts/issued-item"});
			let response = json!({"contract_version":CONTRACT_VERSION,
				"request_id":"synthetic-retained-owner", "status":"completed", "result":{
					"candidate":reference, "native_artifact":reference, "build_receipt":reference,
					"backend_profile":{"id":"backend", "sha256":"b".repeat(64)},
					"target_profile":{"id":"target", "sha256":"c".repeat(64)},
					"codegen_backend":"hia-native-arm64", "llvm_codegen_used":false,
					"external_assembler_used":false, "linker_used":false,
					"native_execution_observed":false, "adopted":false,
					"hosted_scalar_object_profile":profile, "target_triple":target,
					"object_format":format, "hosted_scalar_object_owner_profile":
					format!("hepta.hia.program.arm64-scalar-hia-lowering-object.v{version}")}});
			assert_eq!(
				current.validate_output("hia_emit", &response).is_ok(),
				version <= 4
			);
			assert_eq!(
				retained.validate_output("hia_emit", &response).is_ok(),
				version <= 3
			);
			if version <= 3 {
				for field in ["native_execution_observed", "adopted", "linker_used"] {
					let mut changed = response.clone();
					changed["result"][field] = json!(true);
					assert!(retained.validate_output("hia_emit", &changed).is_err());
					assert!(current.validate_output("hia_emit", &changed).is_err());
				}
			}
		}
	}
}
