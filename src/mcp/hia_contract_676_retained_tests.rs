// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact original 676 owner observation and its description-only successor.
use super::*;

#[test]
fn retained_676_is_explicit_observation_and_never_a_caller_selector() {
	assert_eq!(
		sha256(include_bytes!("hia_tool_catalog_retained_676_v1.json")),
		RETAINED_676_SHA256
	);
	assert_eq!(
		include_bytes!("hia_tool_catalog_retained_676_v1.json").len(),
		451842
	);
	for digest in [RETAINED_676_SHA256.to_uppercase(), "676".to_owned()] {
		assert!(ContractView::for_retained_owner(&digest).is_err());
	}
	assert!(ContractView::for_legacy_observation(RETAINED_676_SHA256).is_err());
	#[cfg(hia_c703_native_contract)]
	assert!(ContractView::for_retained_owner(RETAINED_676_SHA256).is_err());
	#[cfg(not(hia_c703_native_contract))]
	{
		let current_sha = catalog_sha256();
		let original = ContractView::for_retained_owner(RETAINED_676_SHA256).unwrap();
		assert!(!original.is_current());
		assert_eq!(original.sha256(), RETAINED_676_SHA256);
		assert!(original.permits_typed_workspace_profiles());
		assert!(original.permits_complete_pipeline_profiles());
		assert!(original.permits_scalar_call_profiles());
		assert!(original.requires_native_selection_binding());
		assert_eq!(original.catalog().tools.len(), 12);
		let ordinary = json!({"section":"manifest"});
		let mut injected = ordinary.clone();
		injected["observation_catalog_sha256"] = json!(RETAINED_676_SHA256);
		for view in [original, ContractView::current()] {
			view.validate_input("hia_describe", &ordinary).unwrap();
			assert!(view.validate_input("hia_describe", &injected).is_err());
		}
		assert_eq!(catalog_sha256(), current_sha);
		assert_eq!(
			current_sha,
			"12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd"
		);
		assert!(ContractView::for_retained_owner(RETAINED_61325_SHA256).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn current_catalog_recovers_exact_676_by_only_the_reviewed_candidate_description() {
	let original: Value = serde_json::from_slice(RETAINED_676_BYTES).unwrap();
	let mut current: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	assert_eq!(sha256(RETAINED_676_BYTES), RETAINED_676_SHA256);
	assert_eq!(
		sha256(CATALOG_BYTES),
		"12d7fa73c34905f52f8cb6b96e9830b2b71cbb19331166510af5d6bd17f650bd"
	);
	let original_tools = original["tools"].as_array().unwrap();
	let current_tools = current["tools"].as_array_mut().unwrap();
	assert_eq!(original_tools.len(), 12);
	assert_eq!(current_tools.len(), 12);
	let mut changed = 0;
	for (next, previous) in current_tools.iter_mut().zip(original_tools) {
		assert_eq!(next["name"], previous["name"]);
		assert_eq!(next["inputSchema"], previous["inputSchema"]);
		assert_eq!(next["outputSchema"], previous["outputSchema"]);
		if next["name"] == "hia_candidate" {
			assert_eq!(previous["description"], json!("Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. Module contracts are checked against the same selected native graph and admitted Core. The original wrapper, deterministic old-wire projection and contract receipt remain separately bound. The producer retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject that format; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority."));
			assert_eq!(next["description"], json!("Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately. It retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject those formats; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority."));
			next["description"] = previous["description"].clone();
			changed += 1;
		}
		assert_eq!(*next, *previous);
	}
	assert_eq!(changed, 1);
	assert_eq!(current, original);
}
