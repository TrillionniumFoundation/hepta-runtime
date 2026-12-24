// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Synthetic contract controls; these do not observe or execute a Worker.
use super::*;

#[test]
fn hia_retained_contract_registry_is_closed_and_build_profile_specific() {
	let current = ContractView::for_retained_owner(&catalog_sha256()).unwrap();
	assert!(current.is_current());
	assert_eq!(current.sha256(), catalog_sha256());
	for unknown in [
		"0".repeat(64),
		"f".repeat(64),
		RETAINED_61325_SHA256.to_uppercase(),
		RETAINED_EF881_SHA256.to_uppercase(),
		RETAINED_4A5_SHA256.to_uppercase(),
		RETAINED_EBE_SHA256.to_uppercase(),
		RETAINED_6B68_SHA256.to_uppercase(),
		RETAINED_28673_SHA256.to_uppercase(),
		RETAINED_82F8_SHA256.to_uppercase(),
		RETAINED_E2F_SHA256.to_uppercase(),
        RETAINED_6B30_SHA256.to_uppercase(),
	] {
		assert!(ContractView::for_retained_owner(&unknown).is_err());
	}
	#[cfg(hia_c703_native_contract)]
	{
		assert!(ContractView::for_retained_owner(RETAINED_61325_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_EF881_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_967184_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_4A5_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_EBE_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_6B68_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_28673_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_82F8_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_E2F_SHA256).is_err());
        assert!(ContractView::for_retained_owner(RETAINED_6B30_SHA256).is_err());
		assert!(ContractView::for_retained_owner(
			"ecbaecaa9cf622ce7a0c3513a8da9861998176f55c9c45a6bb82b7ff9c22cf29"
		)
		.is_err());
	}
	#[cfg(not(hia_c703_native_contract))]
	{
		let retained = ContractView::for_retained_owner(RETAINED_EF881_SHA256).unwrap();
		assert!(!retained.is_current());
		assert_eq!(retained.sha256(), RETAINED_EF881_SHA256);
		assert!(ContractView::for_retained_owner(
			"5fa3f5dd168df0eb4c3017df5326d916da0983ccc70c9ad2f4d862bb9913ca68"
		)
		.is_err());
		let ordinary = json!({"section":"manifest"});
		current.validate_input("hia_describe", &ordinary).unwrap();
		retained.validate_input("hia_describe", &ordinary).unwrap();
		let mut injected = ordinary;
		injected["observation_catalog_sha256"] = json!(RETAINED_EF881_SHA256);
		assert!(current.validate_input("hia_describe", &injected).is_err());
		assert!(retained.validate_input("hia_describe", &injected).is_err());
		let source_retained = ContractView::for_retained_owner(RETAINED_4A5_SHA256).unwrap();
		assert!(!source_retained.is_current());
		assert_eq!(source_retained.sha256(), RETAINED_4A5_SHA256);
		injected["observation_catalog_sha256"] = json!(RETAINED_4A5_SHA256);
		assert!(current.validate_input("hia_describe", &injected).is_err());
		assert!(source_retained
			.validate_input("hia_describe", &injected)
			.is_err());
		source_retained
			.validate_input("hia_describe", &json!({"section":"manifest"}))
			.unwrap();
	}
	// Initializing a retained view never swaps the public router's contract.
	let source: Value = serde_json::from_slice(CATALOG_BYTES).unwrap();
	assert_eq!(source["tools"].as_array().unwrap().len(), TOOLS.len());
	for tool in source["tools"].as_array().unwrap() {
		let name = tool["name"].as_str().unwrap();
		assert_eq!(description(name), tool["description"].as_str().unwrap());
		assert_eq!(
			Value::Object((*input_schema(name)).clone()),
			tool["inputSchema"]
		);
		assert_eq!(
			Value::Object((*output_schema(name)).clone()),
			tool["outputSchema"]
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_retained_61325_keeps_original_read_contract_and_capability_boundary() {
	assert!(ContractView::for_retained_owner(RETAINED_61325_SHA256).is_err());
	assert_eq!(RETAINED_61325_BYTES.len(), 226542);
	assert_eq!(sha256(RETAINED_61325_BYTES), RETAINED_61325_SHA256);
	let current_sha = catalog_sha256();
	let retained = ContractView::for_legacy_observation(RETAINED_61325_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), RETAINED_61325_SHA256);
	assert_eq!(retained.catalog().tools.len(), 11);
	assert!(!retained.permits_typed_workspace_profiles());
	assert!(!retained.permits_complete_pipeline_profiles());
	assert!(!retained.permits_scalar_call_profiles());
	let arguments = json!({
		"catalog_sha256":RETAINED_61325_SHA256,
		"artifact":reference(), "max_bytes":65536
	});
	retained.validate_input("hia_read", &arguments).unwrap();
	let response = json!({
		"contract_version":CONTRACT_VERSION, "request_id":"original-read",
		"status":"completed", "result":{
			"artifact":reference(), "content":"original bytes",
			"encoding":"utf8", "next_cursor":null
		}
	});
	retained.validate_output("hia_read", &response).unwrap();
	assert!(retained
		.validate_input(
			"hia_slot_status",
			&json!({
				"catalog_sha256":RETAINED_61325_SHA256,
				"request_key":"new-slot", "target_slot":"new-slot"
			})
		)
		.is_err());
	assert!(retained
		.validate_input(
			"hia_candidate",
			&json!({
				"catalog_sha256":RETAINED_61325_SHA256, "context":profile(),
				"request_key":"new-workspace",
				"change":{"kind":"import","format":"core-workspace-json.v1","source":reference()}
			})
		)
		.is_err());
	for view in [retained, ContractView::current()] {
		assert!(view
			.validate_input(
				"hia_describe",
				&json!({
					"section":"manifest", "observation_catalog_sha256":RETAINED_61325_SHA256
				})
			)
			.is_err());
	}
	assert_eq!(catalog_sha256(), current_sha);
	assert_eq!(catalog().tools.len(), TOOLS.len());
}

#[test]
fn hia_retained_schema_recursion_uses_the_explicit_pattern_table() {
	let pattern = "^retained-fixture-only$";
	let explicit = Catalog {
		tools: BTreeMap::new(),
		patterns: BTreeMap::from([(pattern.to_owned(), Regex::new(pattern).unwrap())]),
	};
	let schema = json!({
		"type":"object", "required":["payload"], "additionalProperties":false,
		"properties":{"payload":{"type":"array","minItems":1,"maxItems":1,
			"items":{"allOf":[{"type":"string"},{"pattern":pattern}]}}}
	});
	let ordinary = json!({"payload":["retained-fixture-only"]});
	check_with_catalog(&explicit, &schema, &ordinary, "$", 0).unwrap();
	assert!(check(&schema, &ordinary, "$", 0).is_err());
	assert!(check_with_catalog(&explicit, &schema, &json!({"payload":["other"]}), "$", 0).is_err());
}

#[cfg(not(hia_c703_native_contract))]
fn reference() -> Value {
	json!({"id":"recorded","sha256":"a".repeat(64),"uri":"hia://artifacts/recorded"})
}
#[cfg(not(hia_c703_native_contract))]
fn profile() -> Value {
	json!({"id":"profile","sha256":"b".repeat(64)})
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_61325_keeps_its_original_eleven_tool_scope() {
	assert_eq!(RETAINED_61325_BYTES.len(), 226542);
	assert_eq!(sha256(RETAINED_61325_BYTES), RETAINED_61325_SHA256);
	assert!(ContractView::for_retained_owner(RETAINED_61325_SHA256).is_err());
	let retained = ContractView::for_legacy_observation(RETAINED_61325_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.catalog().tools.len(), 11);
	assert!(!retained.permits_typed_workspace_profiles());
	assert!(!retained.permits_complete_pipeline_profiles());
	assert!(!retained.permits_scalar_call_profiles());
	assert!(!retained.requires_native_selection_binding());
	assert!(ContractView::current().requires_native_selection_binding());
	assert!(ContractView::for_retained_owner(RETAINED_EF881_SHA256)
		.unwrap()
		.requires_native_selection_binding());
	for format in [
		"hia-asm.v1",
		"core-json",
		"hia-asm.v2",
		"core-workspace-json.v1",
	] {
		let request = json!({"catalog_sha256":RETAINED_61325_SHA256,"context":profile(),
			"request_key":"original-import", "change":{"kind":"import", "format":format,
			"source":reference()}});
		assert_eq!(
			retained.validate_input("hia_candidate", &request).is_ok(),
			matches!(format, "hia-asm.v1" | "core-json"),
			"{format}"
		);
	}
	assert!(retained
		.validate_input(
			"hia_slot_status",
			&json!({"catalog_sha256":RETAINED_61325_SHA256,
			"request_key":"original-slot", "target_slot":"original-slot"})
		)
		.is_err());
	assert!(retained
		.validate_input(
			"hia_describe",
			&json!({"section":"manifest",
			"observation_catalog_sha256":RETAINED_61325_SHA256})
		)
		.is_err());
	let emission = json!({
		"contract_version":CONTRACT_VERSION,"request_id":"original-emit","status":"completed",
		"result":{"candidate":reference(),"native_artifact":reference(),"build_receipt":reference(),
			"backend_profile":profile(),"target_profile":profile(),"codegen_backend":"hia-direct",
			"llvm_codegen_used":false,"external_assembler_used":false,"linker_used":false,
			"native_execution_observed":false,"adopted":false}
	});
	retained.validate_output("hia_emit", &emission).unwrap();
	for backend in [
		"hia-selfhost",
		"hia-native-arm64",
		"hia-native-complete-pipeline-source",
	] {
		let mut changed = emission.clone();
		changed["result"]["codegen_backend"] = json!(backend);
		assert!(retained.validate_output("hia_emit", &changed).is_err());
	}
	for field in [
		"typed_scalar_workspace_profile",
		"complete_pipeline_source_profile",
		"scalar_call_execution_profile",
		"hosted_scalar_object_profile",
		"selfhost_delivery_profile",
		"selfhost_execution_profile",
	] {
		let mut changed = emission.clone();
		changed["result"][field] = json!("unreviewed-selection");
		assert!(
			retained.validate_output("hia_emit", &changed).is_err(),
			"{field}"
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn current_catalog_has_only_the_reviewed_import_and_arm_owner_extensions() {
	assert_eq!(RETAINED_6B68_BYTES.len(), 451039);
	assert_eq!(sha256(RETAINED_6B68_BYTES), RETAINED_6B68_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_6B68_BYTES).unwrap();
	// Preserve the historical import/ARM transition on its complete original 676 bytes.
	let mut restored: Value = serde_json::from_slice(RETAINED_676_BYTES).unwrap();
	let candidate = restored["tools"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.find(|tool| tool["name"] == "hia_candidate")
		.unwrap();
	let formats = candidate
		.pointer_mut("/inputSchema/properties/change/oneOf/0/properties/format/enum")
		.unwrap()
		.as_array_mut()
		.unwrap();
	assert_eq!(
		Value::Array(formats.clone()),
		json!([
			"hia-asm.v1",
			"hia-asm.v2",
			"core-json",
			"core-workspace-json.v1",
			"module-workspace-json.v1"
		])
	);
	formats.retain(|format| {
		!matches!(
			format.as_str(),
			Some("hia-asm.v2" | "module-workspace-json.v1")
		)
	});
	let current_description = concat!(
		"An explicitly selected Typed workspace producer accepts ",
		"core-workspace-json.v1 or explicit module-workspace-json.v1 imports. ",
		"Module contracts are checked against the same selected native graph ",
		"and admitted Core. The original wrapper, deterministic old-wire ",
		"projection and contract receipt remain separately bound. The producer retains"
	);
	let original_description = concat!(
		"An explicitly selected Typed workspace producer accepts only ",
		"core-workspace-json.v1 imports. It retains"
	);
	let description = candidate["description"].as_str().unwrap();
	assert_eq!(description.matches(current_description).count(), 1);
	candidate["description"] =
		json!(description.replacen(current_description, original_description, 1));
	let paths = [
		"/outputSchema/properties/result/properties/hosted_scalar_object_owner_profile/enum",
		"/outputSchema/properties/result/allOf/0/else/properties/hosted_scalar_object_owner_profile/enum",
		"/outputSchema/properties/result/allOf/0/else/allOf/0/else/properties/hosted_scalar_object_owner_profile/enum",
	];
	let mut restored_output_enums = 0;
	for tool in restored["tools"].as_array_mut().unwrap() {
		if matches!(tool["name"].as_str(), Some("hia_emit" | "hia_verify")) {
			for path in paths {
				let profiles = tool.pointer_mut(path).unwrap().as_array_mut().unwrap();
				assert_eq!(profiles.len(), 4);
				assert_eq!(
					profiles.pop(),
					Some(json!(
						"hepta.hia.program.arm64-scalar-hia-lowering-object.v4"
					))
				);
				restored_output_enums += 1;
			}
		}
	}
	assert_eq!(restored_output_enums, 6);
	// Includes every output schema, input branch, description and metadata field.
	assert_eq!(restored, previous);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_6b680_keeps_original_capabilities_without_promoting_asm_v2() {
	let current = ContractView::current();
	let retained = ContractView::for_retained_owner(RETAINED_6B68_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), RETAINED_6B68_SHA256);
	assert!(retained.permits_typed_workspace_profiles());
	assert!(retained.permits_complete_pipeline_profiles());
	assert!(retained.permits_scalar_call_profiles());
	for format in [
		"hia-asm.v1",
		"hia-asm.v2",
		"core-json",
		"core-workspace-json.v1",
	] {
		let request = json!({"catalog_sha256":RETAINED_6B68_SHA256,"context":profile(),
			"request_key":"original-import", "change":{"kind":"import", "format":format,
			"source":reference()}});
		current.validate_input("hia_candidate", &request).unwrap();
		assert_eq!(
			retained.validate_input("hia_candidate", &request).is_ok(),
			format != "hia-asm.v2"
		);
	}
	let injected = json!({"section":"manifest", "observation_catalog_sha256":RETAINED_6B68_SHA256});
	assert!(current.validate_input("hia_describe", &injected).is_err());
	assert!(retained.validate_input("hia_describe", &injected).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_retained_4a5_preserves_original_complete_source_and_typed_observations() {
	assert_eq!(RETAINED_4A5_BYTES.len(), 439593);
	assert_eq!(sha256(RETAINED_4A5_BYTES), RETAINED_4A5_SHA256);
	let retained = ContractView::for_retained_owner(RETAINED_4A5_SHA256).unwrap();
	assert!(!retained.is_current());
	assert!(retained.permits_typed_workspace_profiles());
	assert_eq!(retained.catalog().tools.len(), 12);
	let workspace = json!({
		"catalog_sha256":RETAINED_4A5_SHA256, "context":profile(),
		"request_key":"original-workspace",
		"change":{"kind":"import","format":"core-workspace-json.v1","source":reference()}
	});
	retained
		.validate_input("hia_candidate", &workspace)
		.unwrap();
	retained
		.validate_input(
			"hia_slot_status",
			&json!({
				"catalog_sha256":RETAINED_4A5_SHA256,
				"request_key":"original-slot", "target_slot":"original-slot"
			}),
		)
		.unwrap();
	let source_profile = "hepta.hia.agent.complete-pipeline-source-object.v1";
	let emission = json!({
		"contract_version":CONTRACT_VERSION, "request_id":"original-source-emit", "status":"completed",
		"result":{
			"candidate":reference(), "native_artifact":reference(), "build_receipt":reference(),
			"backend_profile":profile(), "target_profile":profile(),
			"codegen_backend":"hia-native-complete-pipeline-source",
			"complete_pipeline_source_profile":source_profile,
			"target_triple":"x86_64-unknown-linux-gnu", "object_format":"elf",
			"llvm_codegen_used":false, "external_assembler_used":false, "linker_used":false,
			"native_execution_observed":false, "adopted":false
		}
	});
	let mut admission: Value =
		serde_json::from_str(include_str!("hia_scoped_proof_fixture.json")).unwrap();
	admission["result"]["complete_pipeline_source_profile"] = json!(source_profile);
	admission["result"]["target_triple"] = json!("x86_64-unknown-linux-gnu");
	admission["result"]["object_format"] = json!("elf");
	admission["result"]["checks"][0]["checker"]["installation"]["catalog_sha256"] =
		json!(RETAINED_4A5_SHA256);
	let older = ContractView::for_retained_owner(RETAINED_967184_SHA256).unwrap();
	for (tool, response) in [("hia_emit", emission), ("hia_verify", admission)] {
		retained.validate_output(tool, &response).unwrap();
		ContractView::current()
			.validate_output(tool, &response)
			.unwrap();
		assert!(older.validate_output(tool, &response).is_err());
		let mut mixed = response;
		mixed["result"]["typed_scalar_workspace_profile"] =
			json!("hepta.hia.agent.typed-scalar-workspace-elf.v1");
		assert!(retained.validate_output(tool, &mixed).is_err());
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_retained_4a5_does_not_promote_new_scalar_execution_markers() {
	let retained = ContractView::for_retained_owner(RETAINED_4A5_SHA256).unwrap();
	let evaluation = json!({
		"baseline_artifact":reference(), "candidate_artifact":reference(),
		"evaluation_receipt":reference(), "report_complete":true,
		"planned_workload_complete":true, "termination_confirmed":true,
		"outcome":"unchanged", "measurements":reference(), "full_cost_ledger":reference(),
		"adopted":false
	});
	let adoption = json!({
		"target_slot":"original-slot", "previous":{"epoch":"0","generation":"0"},
		"current":{"epoch":"1","generation":"1"}, "active_artifact":reference(),
		"adoption_receipt":reference(), "future_calls_only":true
	});
	for (tool, result) in [("hia_evaluate", evaluation), ("hia_adopt", adoption)] {
		let mut response = json!({
			"contract_version":CONTRACT_VERSION, "request_id":"original-execution-shape",
			"status":"completed", "result":result
		});
		retained.validate_output(tool, &response).unwrap();
		ContractView::current()
			.validate_output(tool, &response)
			.unwrap();
		response["result"]["scalar_call_execution_profile"] =
			json!("scalar-call-loaded-execution-v1");
		assert!(retained.validate_output(tool, &response).is_err());
		// Only the new current schema admits this field. Provider admission and
		// its selected result binding remain separate from contract validation.
		ContractView::current()
			.validate_output(tool, &response)
			.unwrap();
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_retained_4a5_preserves_the_original_contract() {
	assert_eq!(RETAINED_4A5_BYTES.len(), 439593);
	assert_eq!(sha256(RETAINED_4A5_BYTES), RETAINED_4A5_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_4A5_BYTES).unwrap();
	// Keep the scalar execution transition fixed to its exact original bytes.
	// The next Core-equivalence transition has its own complete-delta controls.
	assert_eq!(sha256(RETAINED_EBE_BYTES), RETAINED_EBE_SHA256);
	let current: Value = serde_json::from_slice(RETAINED_EBE_BYTES).unwrap();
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
		let suffix = match name.as_str() {
			"hia_evaluate" => Some(" The separately selected scalar-call-loaded-execution-v1 applies original scalar-call SMT before loading and before/after complete RX observation in each owned child. No retained proof skips future same-child validation."),
			"hia_adopt" => Some(" The explicit scalar-call-loaded-execution-v1 retains the same two-subject requirement and fresh future execution checks for its finite unsigned nontrapping call DAG."),
			_ => None,
		};
		if let Some(suffix) = suffix {
			assert_eq!(
				tool["description"],
				json!(format!("{}{suffix}", old["description"].as_str().unwrap())),
				"{name} description differs from its exact reviewed addition"
			);
			tool["description"] = old["description"].clone();
			let result = &mut tool["outputSchema"]["properties"]["result"];
			assert_eq!(
				result["properties"]["scalar_call_execution_profile"],
				json!({"type":"string","enum":["scalar-call-loaded-execution-v1"]})
			);
			assert!(!result["required"]
				.as_array()
				.unwrap()
				.iter()
				.any(|field| field == "scalar_call_execution_profile"));
			result["properties"]
				.as_object_mut()
				.unwrap()
				.remove("scalar_call_execution_profile")
				.unwrap();
			assert_eq!(
				result["not"],
				json!({"required":["selfhost_execution_profile","scalar_call_execution_profile"]})
			);
			result.as_object_mut().unwrap().remove("not").unwrap();
		}
		assert_eq!(*tool, *old, "{name} previous definition was not preserved");
	}
	assert_eq!(restored, previous);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_retained_ef881_inputs_refuse_new_typed_scope() {
	assert_eq!(RETAINED_EF881_BYTES.len(), 254082);
	assert_eq!(sha256(RETAINED_EF881_BYTES), RETAINED_EF881_SHA256);
	let retained = ContractView::for_retained_owner(RETAINED_EF881_SHA256).unwrap();
	let current = ContractView::current();
	let mut candidate = json!({
		"catalog_sha256":RETAINED_EF881_SHA256, "context":profile(),
		"request_key":"candidate-original",
		"change":{"kind":"import","format":"core-json","source":reference()}
	});
	current.validate_input("hia_candidate", &candidate).unwrap();
	retained
		.validate_input("hia_candidate", &candidate)
		.unwrap();
	candidate["change"]["format"] = json!("core-workspace-json.v1");
	current.validate_input("hia_candidate", &candidate).unwrap();
	assert!(retained
		.validate_input("hia_candidate", &candidate)
		.is_err());

	let mut emit = json!({
		"catalog_sha256":RETAINED_EF881_SHA256, "context":profile(),
		"request_key":"emit-original", "candidate":reference(),
		"backend_profile":profile(), "output_kind":"object",
		"codegen":{"kind":"canonical","lowering_profile":profile()},
		"verification_receipts":[]
	});
	current.validate_input("hia_emit", &emit).unwrap();
	retained.validate_input("hia_emit", &emit).unwrap();
	emit["output_kind"] = json!("executable");
	current.validate_input("hia_emit", &emit).unwrap();
	assert!(retained.validate_input("hia_emit", &emit).is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hia_retained_ef881_router_compatibility_is_the_exact_reviewed_additive_delta() {
	let old: Value = serde_json::from_slice(RETAINED_EF881_BYTES).unwrap();
	// Preserve this historical delta against its exact reviewed parent.
	// The complete-pipeline contract test binds the new current extension.
	let current: Value = serde_json::from_slice(RETAINED_967184_BYTES).unwrap();
	assert_eq!(old["tools"].as_array().unwrap().len(), LEGACY_TOOLS.len());
	assert_eq!(current["tools"].as_array().unwrap().len(), TOOLS.len());
	for old_tool in old["tools"].as_array().unwrap() {
		let name = old_tool["name"].as_str().unwrap();
		let new_tool = current["tools"]
			.as_array()
			.unwrap()
			.iter()
			.find(|tool| tool["name"].as_str() == Some(name))
			.unwrap();
		let mut input = new_tool["inputSchema"].clone();
		match name {
			"hia_candidate" => input["properties"]["change"]["oneOf"][0]["properties"]["format"]
				["enum"]
				.as_array_mut()
				.unwrap()
				.retain(|v| v.as_str() != Some("core-workspace-json.v1")),
			"hia_emit" => input["properties"]["output_kind"]["enum"]
				.as_array_mut()
				.unwrap()
				.retain(|v| v.as_str() != Some("executable")),
			_ => {}
		}
		assert_eq!(input, old_tool["inputSchema"], "{name} input delta widened");

		let mut output = new_tool["outputSchema"].clone();
		if name == "hia_verify" {
			let method = "independent_scalar_call_supplied_elf_validation";
			for pointer in [
				"/properties/result/properties/checks/items/properties/checker/properties/method/enum",
				"/properties/result/allOf/0/else/properties/checks/items/properties/checker/properties/method/enum",
			] {
				let methods = output.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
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
		if matches!(name, "hia_emit" | "hia_verify") {
			let original = &old_tool["outputSchema"]["properties"]["result"];
			let next = &output["properties"]["result"];
			assert_eq!(next["allOf"].as_array().unwrap().len(), 1);
			assert_eq!(
				next["allOf"][0]["if"],
				json!({"required":["typed_scalar_workspace_profile"]})
			);
			assert_eq!(next["allOf"][0]["else"], *original);
			assert_eq!(next["required"], original["required"]);
			assert_eq!(
				next["additionalProperties"],
				original["additionalProperties"]
			);
			let mut properties = next["properties"].as_object().unwrap().clone();
			assert!(properties
				.remove("typed_scalar_workspace_profile")
				.is_some());
			let mut expected = original["properties"].as_object().unwrap().clone();
			for (field, addition) in [
				("codegen_backend", "hia-native-typed-modules"),
				("target_triple", "x86_64-unknown-linux-gnu"),
				("object_format", "elf"),
			] {
				if field == "codegen_backend" && name == "hia_verify" {
					continue;
				}
				let values = expected.get_mut(field).unwrap()["enum"]
					.as_array_mut()
					.unwrap();
				assert!(!values.iter().any(|v| v.as_str() == Some(addition)));
				values.push(json!(addition));
			}
			assert_eq!(properties, expected, "{name} result property delta widened");
			output["properties"]["result"] = original.clone();
		}
		assert_eq!(
			output, old_tool["outputSchema"],
			"{name} output delta widened"
		);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_28673_adds_only_the_reviewed_asm_v2_import_format() {
	assert_eq!(RETAINED_6B68_BYTES.len(), 451039);
	assert_eq!(sha256(RETAINED_6B68_BYTES), RETAINED_6B68_SHA256);
	assert_eq!(RETAINED_28673_BYTES.len(), 451075);
	assert_eq!(sha256(RETAINED_28673_BYTES), RETAINED_28673_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_6B68_BYTES).unwrap();
	// Preserve this historical transition against its exact original successor.
	let mut restored: Value = serde_json::from_slice(RETAINED_28673_BYTES).unwrap();
	let candidate = restored["tools"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.find(|tool| tool["name"] == "hia_candidate")
		.unwrap();
	let formats = candidate
		.pointer_mut("/inputSchema/properties/change/oneOf/0/properties/format/enum")
		.unwrap()
		.as_array_mut()
		.unwrap();
	assert_eq!(
		Value::Array(formats.clone()),
		json!([
			"hia-asm.v1",
			"hia-asm.v2",
			"core-json",
			"core-workspace-json.v1"
		])
	);
	formats.retain(|format| format.as_str() != Some("hia-asm.v2"));
	// Includes every output schema, input branch, description and metadata field.
	assert_eq!(restored, previous);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_adds_only_the_reviewed_declared_module_import() {
	assert_eq!(RETAINED_82F8_BYTES.len(), 451319);
	assert_eq!(sha256(RETAINED_82F8_BYTES), RETAINED_82F8_SHA256);
	assert_eq!(RETAINED_28673_BYTES.len(), 451075);
	assert_eq!(sha256(RETAINED_28673_BYTES), RETAINED_28673_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_28673_BYTES).unwrap();
	let mut restored: Value = serde_json::from_slice(RETAINED_82F8_BYTES).unwrap();
	let original = previous["tools"]
		.as_array()
		.unwrap()
		.iter()
		.find(|tool| tool["name"] == "hia_candidate")
		.unwrap();
	let candidate = restored["tools"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.find(|tool| tool["name"] == "hia_candidate")
		.unwrap();
	let expected_description = original["description"]
		.as_str()
		.unwrap()
		.replacen(
			"accepts only core-workspace-json.v1 imports.",
			"accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately.",
			1,
		)
		.replacen("Other producers reject that format;", "Other producers reject those formats;", 1);
	assert_eq!(candidate["description"], json!(expected_description));
	candidate["description"] = original["description"].clone();
	let formats = candidate
		.pointer_mut("/inputSchema/properties/change/oneOf/0/properties/format/enum")
		.unwrap()
		.as_array_mut()
		.unwrap();
	assert_eq!(
		Value::Array(formats.clone()),
		json!([
			"hia-asm.v1",
			"hia-asm.v2",
			"core-json",
			"core-workspace-json.v1",
			"module-workspace-json.v1"
		])
	);
	formats.retain(|format| format.as_str() != Some("module-workspace-json.v1"));
	// Every other input, output, description and metadata field must be identical.
	assert_eq!(restored, previous);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_28673_keeps_asm_v2_and_original_profiles_without_module_import() {
	let current = ContractView::current();
	let retained = ContractView::for_retained_owner(RETAINED_28673_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), RETAINED_28673_SHA256);
	assert_eq!(retained.catalog().tools.len(), 12);
	assert!(retained.permits_typed_workspace_profiles());
	assert!(retained.permits_complete_pipeline_profiles());
	assert!(retained.permits_scalar_call_profiles());
	assert!(retained.requires_native_selection_binding());
	for format in [
		"hia-asm.v1",
		"hia-asm.v2",
		"core-json",
		"core-workspace-json.v1",
		"module-workspace-json.v1",
	] {
		let request = json!({"catalog_sha256":RETAINED_28673_SHA256,"context":profile(),
			"request_key":"original-import", "change":{"kind":"import", "format":format,
			"source":reference()}});
		current.validate_input("hia_candidate", &request).unwrap();
		assert_eq!(
			retained.validate_input("hia_candidate", &request).is_ok(),
			format != "module-workspace-json.v1",
			"{format}"
		);
	}
	retained
		.validate_input(
			"hia_slot_status",
			&json!({"catalog_sha256":RETAINED_28673_SHA256,
				"request_key":"original-slot", "target_slot":"original-slot"}),
		)
		.unwrap();
	for field in ["observation_catalog_sha256", "contract_view", "profile"] {
		let mut injected = json!({"section":"manifest"});
		injected[field] = json!(RETAINED_28673_SHA256);
		assert!(current.validate_input("hia_describe", &injected).is_err());
		assert!(retained.validate_input("hia_describe", &injected).is_err());
	}
	// Resolving an old owner does not replace the public router's current schemas.
	assert_eq!(ContractView::current().sha256(), catalog_sha256());
	assert!(ContractView::current().is_current());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_28673_complete_owner_is_observation_only_and_keeps_all_bindings() {
	use crate::mcp::hia_provider::{prepare_request, retained_tests::fixture_with_catalog};
	use crate::mcp::hia_worker_release::WorkerReleaseSubject;
	use std::path::Path;
	let (config, owner) = fixture_with_catalog(
		Path::new("/synthetic/controller"),
		"original 28673 bytes",
		RETAINED_28673_SHA256,
	);
	let contract = owner
		.observe_retained("hia_artifact", &owner.transport_arguments, &config)
		.unwrap();
	assert_eq!(contract.sha256(), RETAINED_28673_SHA256);
	assert!(!contract.is_current());
	assert!(owner.validate().is_err());
	assert!(owner
		.observe("hia_artifact", &owner.transport_arguments, &config)
		.is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
	assert!(prepare_request(
		&config,
		"hia_artifact",
		owner.transport_arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap_err()
	.to_string()
	.contains("catalog changed"));
	assert!(WorkerReleaseSubject::parse(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256,
	)
	.is_err());
	for variation in 0..5 {
		let mut changed = owner.clone();
		match variation {
			0 => changed.prepared.params.stdin.as_mut().unwrap().push(' '),
			1 => changed.capture.subject_json.push(' '),
			2 => changed.prepared.profile.backend_sha256 = "f".repeat(64),
			3 => changed.prepared.profile.catalog_sha256 = "f".repeat(64),
			_ => changed.lease_subject.authority_sha256 = "f".repeat(64),
		}
		assert!(changed.validate_retained().is_err(), "binding {variation}");
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f_adds_only_the_reviewed_describe_observation_key() {
	assert_eq!(RETAINED_82F8_BYTES.len(), 451319);
	assert_eq!(sha256(RETAINED_82F8_BYTES), RETAINED_82F8_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_82F8_BYTES).unwrap();
	assert_eq!(RETAINED_E2F_BYTES.len(), 451950);
	assert_eq!(sha256(RETAINED_E2F_BYTES), RETAINED_E2F_SHA256);
	let mut restored: Value = serde_json::from_slice(RETAINED_E2F_BYTES).unwrap();
	let original = previous["tools"]
		.as_array()
		.unwrap()
		.iter()
		.find(|tool| tool["name"] == "hia_describe")
		.unwrap();
	let describe = restored["tools"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.find(|tool| tool["name"] == "hia_describe")
		.unwrap();
	let suffix = " Use a new observation_key for an explicit current observation; retry the same key with identical arguments to observe its original result. Omitting the key preserves legacy discovery replay.";
	assert_eq!(
		describe["description"],
		json!(format!(
			"{}{suffix}",
			original["description"].as_str().unwrap()
		))
	);
	assert_eq!(
		describe["inputSchema"]["properties"]
			.as_object_mut()
			.unwrap()
			.remove("observation_key"),
		Some(
			json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$",
			"description":"One explicit read-only observation. ASCII identifier, 1-192 characters; no whitespace. Reuse only for an identical retry."})
		)
	);
	assert_eq!(
		describe["outputSchema"]["properties"]["result"]["properties"]
			.as_object_mut()
			.unwrap()
			.remove("observation_key"),
		Some(json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"}))
	);
	describe["description"] = original["description"].clone();
	// Complete equality also preserves both required lists and every other tool.
	assert_eq!(restored, previous);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_keeps_original_profiles_and_legacy_describe_observations() {
	let later = ContractView::for_retained_owner(RETAINED_E2F_SHA256).unwrap();
	assert!(!later.is_current());
	assert!(later.permits_module_profiles());
	let retained = ContractView::for_retained_owner(RETAINED_82F8_SHA256).unwrap();
	assert!(!retained.is_current());
	assert_eq!(retained.sha256(), RETAINED_82F8_SHA256);
	assert_eq!(retained.catalog().tools.len(), 12);
	assert!(retained.permits_typed_workspace_profiles());
	assert!(retained.permits_complete_pipeline_profiles());
	assert!(retained.permits_scalar_call_profiles());
	assert!(retained.permits_module_profiles());
	assert!(retained.requires_native_selection_binding());
	for format in [
		"hia-asm.v1",
		"hia-asm.v2",
		"core-json",
		"core-workspace-json.v1",
		"module-workspace-json.v1",
	] {
		let request = json!({"catalog_sha256":RETAINED_82F8_SHA256,"context":profile(),
			"request_key":"original-import","change":{"kind":"import","format":format,"source":reference()}});
		retained.validate_input("hia_candidate", &request).unwrap();
		later.validate_input("hia_candidate", &request).unwrap();
	}
	retained
		.validate_input(
			"hia_slot_status",
			&json!({"catalog_sha256":RETAINED_82F8_SHA256,
		"request_key":"original-slot","target_slot":"original-slot"}),
		)
		.unwrap();
	let request = json!({"section":"manifest"});
	retained.validate_input("hia_describe", &request).unwrap();
	later.validate_input("hia_describe", &request).unwrap();
	let response = json!({"contract_version":CONTRACT_VERSION,"request_id":"original-describe","status":"completed",
		"result":{"catalog_sha256":RETAINED_82F8_SHA256,"manifest":reference(),"language_catalogs":[],
			"backend_profiles":[],"artifact_profiles":[],"resources":[],"next_cursor":null}});
	retained.validate_output("hia_describe", &response).unwrap();
	later.validate_output("hia_describe", &response).unwrap();
	let mut observed_request = request.clone();
	observed_request["observation_key"] = json!("new-observation");
	assert!(retained
		.validate_input("hia_describe", &observed_request)
		.is_err());
	later
		.validate_input("hia_describe", &observed_request)
		.unwrap();
	let mut observed_response = response;
	observed_response["result"]["observation_key"] = json!("new-observation");
	assert!(retained
		.validate_output("hia_describe", &observed_response)
		.is_err());
	later
		.validate_output("hia_describe", &observed_response)
		.unwrap();
	for field in ["observation_catalog_sha256", "contract_view", "profile"] {
		let mut injected = request.clone();
		injected[field] = json!(RETAINED_82F8_SHA256);
		assert!(retained.validate_input("hia_describe", &injected).is_err());
		assert!(later.validate_input("hia_describe", &injected).is_err());
	}
	assert_eq!(ContractView::current().sha256(), catalog_sha256());
	assert!(ContractView::current().is_current());
	// The exact previous 12d catalog keeps its original refusal after current
	// source regeneration; the new current observation schema is checked below.
	let previous_current = ContractView::for_retained_owner(RETAINED_12D_SHA256).unwrap();
	assert!(!previous_current.is_current());
	assert!(previous_current
		.validate_input("hia_describe", &observed_request)
		.is_err());
	assert!(previous_current
		.validate_output("hia_describe", &observed_response)
		.is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_82f8_complete_owner_is_observation_only_and_keeps_all_bindings() {
	use crate::mcp::hia_provider::{prepare_request, retained_tests::fixture_with_catalog};
	use crate::mcp::hia_worker_release::WorkerReleaseSubject;
	use std::path::Path;
	let (config, owner) = fixture_with_catalog(
		Path::new("/synthetic/controller"),
		"original 82f8 bytes",
		RETAINED_82F8_SHA256,
	);
	let contract = owner
		.observe_retained("hia_artifact", &owner.transport_arguments, &config)
		.unwrap();
	assert_eq!(contract.sha256(), RETAINED_82F8_SHA256);
	assert!(!contract.is_current());
	assert!(owner.validate().is_err());
	assert!(owner
		.observe("hia_artifact", &owner.transport_arguments, &config)
		.is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
	assert!(prepare_request(
		&config,
		"hia_artifact",
		owner.transport_arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap_err()
	.to_string()
	.contains("catalog changed"));
	assert!(WorkerReleaseSubject::parse(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256,
	)
	.is_err());
	for variation in 0..5 {
		let mut changed = owner.clone();
		match variation {
			0 => changed.prepared.params.stdin.as_mut().unwrap().push(' '),
			1 => changed.capture.subject_json.push(' '),
			2 => changed.prepared.profile.backend_sha256 = "f".repeat(64),
			3 => changed.prepared.profile.catalog_sha256 = "f".repeat(64),
			_ => changed.lease_subject.authority_sha256 = "f".repeat(64),
		}
		assert!(changed.validate_retained().is_err(), "binding {variation}");
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_e2f_complete_owner_is_observation_only_and_keeps_all_bindings() {
	use crate::mcp::hia_provider::{prepare_request, retained_tests::fixture_with_catalog};
	use crate::mcp::hia_worker_release::WorkerReleaseSubject;
	use std::path::Path;
	let (config, owner) = fixture_with_catalog(
		Path::new("/synthetic/controller"),
		"original e2f bytes",
		RETAINED_E2F_SHA256,
	);
	let contract = owner
		.observe_retained("hia_artifact", &owner.transport_arguments, &config)
		.unwrap();
	assert_eq!(contract.sha256(), RETAINED_E2F_SHA256);
	assert!(!contract.is_current());
	assert!(owner.validate().is_err());
	assert!(owner
		.observe("hia_artifact", &owner.transport_arguments, &config)
		.is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
	assert!(prepare_request(
		&config,
		"hia_artifact",
		owner.transport_arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap_err()
	.to_string()
	.contains("catalog changed"));
	assert!(WorkerReleaseSubject::parse(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256,
	)
	.is_err());
	for variation in 0..5 {
		let mut changed = owner.clone();
		match variation {
			0 => changed.prepared.params.stdin.as_mut().unwrap().push(' '),
			1 => changed.capture.subject_json.push(' '),
			2 => changed.prepared.profile.backend_sha256 = "f".repeat(64),
			3 => changed.prepared.profile.catalog_sha256 = "f".repeat(64),
			_ => changed.lease_subject.authority_sha256 = "f".repeat(64),
		}
		assert!(changed.validate_retained().is_err(), "binding {variation}");
	}
}

#[test]
fn retained_12d_registry_is_closed_and_preserves_original_capabilities() {
	assert!(ContractView::for_retained_owner(&RETAINED_12D_SHA256.to_uppercase()).is_err());
	assert!(ContractView::for_retained_owner(&RETAINED_12D_SHA256[..63]).is_err());
	assert!(ContractView::for_legacy_observation(RETAINED_12D_SHA256).is_err());
	#[cfg(hia_c703_native_contract)]
	{
		assert!(ContractView::for_retained_owner(RETAINED_12D_SHA256).is_err());
	}
	#[cfg(not(hia_c703_native_contract))]
	{
		assert_eq!(RETAINED_12D_BYTES.len(), 451805);
		assert_eq!(sha256(RETAINED_12D_BYTES), RETAINED_12D_SHA256);
		let retained = ContractView::for_retained_owner(RETAINED_12D_SHA256).unwrap();
		assert!(!retained.is_current());
		assert_eq!(retained.sha256(), RETAINED_12D_SHA256);
		assert_eq!(retained.catalog().tools.len(), 12);
		assert!(retained.permits_typed_workspace_profiles());
		assert!(retained.permits_complete_pipeline_profiles());
		assert!(retained.permits_scalar_call_profiles());
		assert!(retained.permits_module_profiles());
		assert!(retained.requires_native_selection_binding());
		let arguments = json!({"section":"manifest"});
		retained.validate_input("hia_describe", &arguments).unwrap();
		for field in [
			"observation_key",
			"observation_catalog_sha256",
			"contract_view",
			"profile",
		] {
			let mut changed = arguments.clone();
			changed[field] = json!("original-observation");
			assert!(retained.validate_input("hia_describe", &changed).is_err());
		}
		let response = json!({"contract_version":CONTRACT_VERSION,"request_id":"retained-12d",
			"status":"completed","result":{"catalog_sha256":RETAINED_12D_SHA256,
			"manifest":reference(),"language_catalogs":[],"backend_profiles":[],
			"artifact_profiles":[],"resources":[],"next_cursor":null}});
		retained.validate_output("hia_describe", &response).unwrap();
		let mut changed = response;
		changed["result"]["observation_key"] = json!("original-observation");
		assert!(retained.validate_output("hia_describe", &changed).is_err());
		assert!(ContractView::current().is_current());
		assert_ne!(catalog_sha256(), RETAINED_12D_SHA256);
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn current_catalog_adds_only_the_reviewed_observation_to_retained_12d() {
	assert_eq!(RETAINED_12D_BYTES.len(), 451805);
	assert_eq!(sha256(RETAINED_12D_BYTES), RETAINED_12D_SHA256);
	let previous: Value = serde_json::from_slice(RETAINED_12D_BYTES).unwrap();
	let mut restored: Value = serde_json::from_slice(RETAINED_A052_BYTES).unwrap();
	let original = previous["tools"]
		.as_array()
		.unwrap()
		.iter()
		.find(|tool| tool["name"] == "hia_describe")
		.unwrap();
	let describe = restored["tools"]
		.as_array_mut()
		.unwrap()
		.iter_mut()
		.find(|tool| tool["name"] == "hia_describe")
		.unwrap();
	let suffix = " Use a new observation_key for an explicit current observation; retry the same key with identical arguments to observe its original result. Omitting the key preserves legacy discovery replay.";
	assert_eq!(
		describe["description"],
		json!(format!(
			"{}{suffix}",
			original["description"].as_str().unwrap()
		))
	);
	assert_eq!(
		describe["inputSchema"]["properties"]
			.as_object_mut()
			.unwrap()
			.remove("observation_key"),
		Some(
			json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$",
			"description":"One explicit read-only observation. ASCII identifier, 1-192 characters; no whitespace. Reuse only for an identical retry."})
		)
	);
	assert_eq!(
		describe["outputSchema"]["properties"]["result"]["properties"]
			.as_object_mut()
			.unwrap()
			.remove("observation_key"),
		Some(json!({"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"}))
	);
	describe["description"] = original["description"].clone();
	// Complete equality also preserves both required lists and every other tool.
	assert_eq!(restored, previous);
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn retained_12d_complete_owner_is_observation_only_and_keeps_all_bindings() {
	use crate::mcp::hia_provider::{prepare_request, retained_tests::fixture_with_catalog};
	use crate::mcp::hia_worker_release::WorkerReleaseSubject;
	use std::path::Path;
	let (config, owner) = fixture_with_catalog(
		Path::new("/synthetic/controller"),
		"original 12d bytes",
		RETAINED_12D_SHA256,
	);
	let contract = owner
		.observe_retained("hia_artifact", &owner.transport_arguments, &config)
		.unwrap();
	assert_eq!(contract.sha256(), RETAINED_12D_SHA256);
	assert!(!contract.is_current());
	assert!(owner.validate().is_err());
	assert!(owner
		.observe("hia_artifact", &owner.transport_arguments, &config)
		.is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
	assert!(prepare_request(
		&config,
		"hia_artifact",
		owner.transport_arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap_err()
	.to_string()
	.contains("catalog changed"));
	assert!(WorkerReleaseSubject::parse(
		&owner.capture.subject_json,
		&owner.capture.subject_sha256,
	)
	.is_err());
	for variation in 0..5 {
		let mut changed = owner.clone();
		match variation {
			0 => changed.prepared.params.stdin.as_mut().unwrap().push(' '),
			1 => changed.capture.subject_json.push(' '),
			2 => changed.prepared.profile.backend_sha256 = "f".repeat(64),
			3 => changed.prepared.profile.catalog_sha256 = "f".repeat(64),
			_ => changed.lease_subject.authority_sha256 = "f".repeat(64),
		}
		assert!(changed.validate_retained().is_err(), "binding {variation}");
	}
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn hosted_scalar_module_retains_complete_a052_owner_as_observation_only() {
	use crate::mcp::hia_provider::{prepare_request, retained_tests::fixture_with_catalog};
	use crate::mcp::hia_worker_release::WorkerReleaseSubject;
	use std::path::Path;
	let (config,owner)=fixture_with_catalog(Path::new("/synthetic/controller"),
		"original a052 bytes", RETAINED_A052_SHA256);
	let view=owner.observe_retained("hia_artifact",&owner.transport_arguments,&config).unwrap();
	assert_eq!(view.sha256(),RETAINED_A052_SHA256);
	assert!(!view.is_current());
	assert!(view.permits_module_profiles());
	assert!(view.permits_scalar_call_profiles());
	assert!(view.permits_typed_workspace_profiles());
	assert!(view.permits_complete_pipeline_profiles());
	assert!(!view.permits_hosted_scalar_module_profiles());
	assert!(owner.validate().is_err());
	assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
	assert!(prepare_request(&config,"hia_artifact",owner.transport_arguments.clone(),Path::new("/controller")).is_err());
	assert!(WorkerReleaseSubject::parse(&owner.capture.subject_json,&owner.capture.subject_sha256).is_err());
	let mut changed=owner.clone();
	changed.prepared.profile.hosted_scalar_module_object_profile=Some(crate::mcp::hia_provider::HostedScalarModuleObjectProfile::MacosArm64ScalarModuleV1);
	assert!(changed.validate_retained().is_err());
}

#[cfg(not(hia_c703_native_contract))]
#[test]
fn x64_catalog_retains_complete_6b30_owner_as_observation_only() {
    use crate::mcp::hia_provider::{prepare_request, retained_tests::fixture_with_catalog};
    use crate::mcp::hia_worker_release::WorkerReleaseSubject;
    use std::path::Path;
    assert_eq!(RETAINED_6B30_BYTES.len(),560412);
    assert_eq!(sha256(RETAINED_6B30_BYTES),RETAINED_6B30_SHA256);
    let (config,owner)=fixture_with_catalog(Path::new("/synthetic/controller"),"original 6b30 bytes",RETAINED_6B30_SHA256);
    let view=owner.observe_retained("hia_artifact",&owner.transport_arguments,&config).unwrap();
    assert_eq!(view.sha256(),RETAINED_6B30_SHA256);
    assert!(!view.is_current());
    assert!(view.permits_hosted_scalar_module_profiles());
    assert!(!view.permits_hosted_x64_leaf_module_plan());
    assert!(view.permits_module_profiles());
    assert!(owner.validate().is_err());
    assert!(crate::mcp::runtime::hia_release_ledger::request(&owner).is_err());
    assert!(prepare_request(&config,"hia_artifact",owner.transport_arguments.clone(),Path::new("/controller")).is_err());
    assert!(WorkerReleaseSubject::parse(&owner.capture.subject_json,&owner.capture.subject_sha256).is_err());
    let mut changed=owner.clone();
    changed.prepared.profile.hosted_x64_scalar_leaf_module_plan_profile=Some(crate::mcp::hia_provider::HostedX64LeafModulePlanProfile::X64ScalarLeafModuleV1);
    assert!(changed.validate_retained().is_err());
}
