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
		RETAINED_EF881_SHA256.to_uppercase(),
	] {
		assert!(ContractView::for_retained_owner(&unknown).is_err());
	}
	#[cfg(hia_c703_native_contract)]
	{
		assert!(ContractView::for_retained_owner(RETAINED_EF881_SHA256).is_err());
		assert!(ContractView::for_retained_owner(RETAINED_967184_SHA256).is_err());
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
