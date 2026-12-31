// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Exact current-to-a052 migration relation; no retained-owner selector is added.

use super::*;
use std::collections::BTreeMap;

// Complete original a052 catalog read from commit
// 735f02f39399ed8418d58ae21dd71d45700ea349: 452436 bytes,
// SHA256 a05277154cb444dafa2b986f53df6110a0949fbce15d2e0cf38e4c191ca76394.
// The Python catalog controls separately recover those exact original bytes.
const ORIGINAL_CANONICAL_SHA256: &str =
	"4224fe8caa1109bf6945e275a5c625acee04df7b678a33a5e3137239dbc542c3";
const ORIGINAL_CANDIDATE_SHA256: &str =
	"3c524b00dc70201aaa130d15a40d54dc527cdb3f8286e77ae92f6bf8504b4e0f";
const MIGRATION_DESCRIPTION: &str = "Create an isolated candidate by importing source, explicitly migrating through a declared hosted adapter, or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. Migration binds the exact original source artifact, adapter, legacy profile and target canonical Core version. It retains the original adapter relation separately from admission and proves no behavioral equivalence. Selected native or producer modes reject migration without fallback. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately. It retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject those formats; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority.";
const ORIGINAL_DESCRIPTION: &str = "Create an isolated candidate by importing source or applying an exact-base structured Core patch from a retained artifact. Existing HIA patch schemas define permitted edits and interface policy. Recheck the whole resulting Core. Success means admission only; it does not prove equivalence, execute native code, or adopt the candidate. Reuse a request key only with identical arguments. An explicitly selected Typed workspace producer accepts core-workspace-json.v1 or explicit module-workspace-json.v1 imports. The declared-module form checks exact interfaces through the same native graph and retains its original wrapper and deterministic legacy projection separately. It retains the original workspace separately from canonical Core, binds the compile-only context entry and actual installed three-owner identity, and invokes no module-object or linker entry during admission. Other producers reject those formats; patches do not carry authority to replace this binding. A separate operator-pinned complete-pipeline source profile imports primitive-v8 core-json only and retains one closed workspace with the exact source, cold report, pipeline manifest and executable originals. No tool argument selects these paths or grants execution authority.";

fn sorted(value: &Value) -> Value {
	match value {
		Value::Object(object) => {
			let ordered: BTreeMap<_, _> = object.iter().collect();
			Value::Object(
				ordered
					.into_iter()
					.map(|(key, value)| (key.clone(), sorted(value)))
					.collect(),
			)
		}
		Value::Array(values) => Value::Array(values.iter().map(sorted).collect()),
		_ => value.clone(),
	}
}

fn canonical(value: &Value) -> Vec<u8> {
	serde_json::to_vec(&sorted(value)).unwrap()
}

fn migration_branches() -> Vec<Value> {
	let artifact = json!({
		"type":"object",
		"properties":{
			"id":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"},
			"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
			"uri":{"type":"string","pattern":"^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$"}
		},
		"required":["id","sha256","uri"],"additionalProperties":false
	});
	[
		("upgrade_core_to_v6", "hepta.hia.program.v6", true),
		("upgrade_core_to_v7", "hepta.hia.program.v7", true),
		("import_legacy_composite_v2", "hepta.hia.program.v6", false),
	]
	.into_iter()
	.map(|(adapter, target, legacy)| {
		let legacy_profile = if legacy {
			json!({"anyOf":[{"type":"string","enum":["closed-ssa-integer-byte-resources-bulk-64-v2"]},{"type":"null"}]})
		} else {
			json!({"type":"null"})
		};
		json!({
			"type":"object",
			"properties":{
				"kind":{"const":"migrate"},"adapter":{"const":adapter},
				"source":artifact.clone(),"target_core_schema":{"const":target},
				"legacy_profile":legacy_profile,"source_map":{"type":"boolean"}
			},
			"required":["kind","adapter","source","target_core_schema"],
			"additionalProperties":false
		})
	})
	.collect()
}

/// The one additional current resource migration is independently closed.
fn resource_migration_branch() -> Value {
	json!({
		"type":"object",
		"properties":{
			"kind":{"const":"migrate"},
			"adapter":{"const":"upgrade_core_v8_to_v9"},
			"source":{
				"type":"object",
				"properties":{
					"id":{"type":"string","pattern":"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,191}$"},
					"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
					"uri":{"type":"string","pattern":"^hia://artifacts/[A-Za-z0-9][A-Za-z0-9._~-]{0,191}$"}
				},
				"required":["id","sha256","uri"],"additionalProperties":false
			},
			"target_core_schema":{"const":"hepta.hia.program.v9"},
			"legacy_profile":{"type":"null"},
			"source_map":{"type":"boolean"}
		},
		"required":["kind","adapter","source","target_core_schema"],
		"additionalProperties":false
	})
}

const WORD64_VALIDATION_METHOD: &str = "independent_borrowed_word64_supplied_elf_validation";
const WORD64_CHECKER_ENUMS: [&str; 3] = [
	"/outputSchema/properties/result/properties/checks/items/properties/checker/properties/method/enum",
	"/outputSchema/properties/result/allOf/0/else/properties/checks/items/properties/checker/properties/method/enum",
	"/outputSchema/properties/result/allOf/0/else/allOf/0/else/properties/checks/items/properties/checker/properties/method/enum",
];

/// Undo only the three reviewed checker-enum insertions; never alter live input.
fn restore_pre_word64_validation(mut tool: Value) -> Value {
	if tool["name"] != "hia_verify" {
		return tool;
	}
	for pointer in WORD64_CHECKER_ENUMS {
		let methods = tool
			.pointer_mut(pointer)
			.and_then(Value::as_array_mut)
			.expect("word64 checker enum");
		assert_eq!(
			methods
				.iter()
				.filter(|value| **value == WORD64_VALIDATION_METHOD)
				.count(),
			1,
			"word64 checker member count"
		);
		let index = methods
			.iter()
			.position(|value| *value == WORD64_VALIDATION_METHOD)
			.unwrap();
		assert!(
			index > 0 && index + 1 < methods.len(),
			"word64 checker order"
		);
		assert_eq!(
			&methods[index - 1..=index + 1],
			[
				json!("independent_scalar_call_supplied_elf_validation"),
				json!(WORD64_VALIDATION_METHOD),
				json!("independent_scalar_call_core_equivalence"),
			],
			"word64 checker order"
		);
		methods.remove(index);
	}
	tool
}

const MODULE_SELFHOST_PROFILE: &str = "hepta.hia.agent.module-selfhost-object.v1";
const PRE_MODULE_CANONICAL_SHA256: &str =
	"72b1153b734907a535e6156405283064fd4cb1aa45c69f380f00526ec8ba055a";

fn module_selfhost_suffix(name: &str) -> Option<&'static str> {
	match name {
		"hia_candidate" => Some(" An exclusive operator-pinned module-selfhost-object profile accepts only declared module-workspace-json.v1. It runs the original native graph and complete interface/Core checks, retaining the original wrapper and full canonical Core. Tool arguments cannot select either executable."),
		"hia_verify" => Some(" Module selfhost supports only fresh graph/interface/Core admission, with subject.kind=core and no base. No machine-code, equivalence or execution proof is offered."),
		"hia_emit" => Some(" Module selfhost repeats graph/interface/Core admission and compares all issued canonical bytes before the original pinned selfhost compiler emits an object. No inline, direct-emitter or linker fallback occurs. Replay checks original bytes without codegen. Source maps are separate from the unimplemented machine map; execution, adoption and slots remain unavailable."),
		_ => None,
	}
}

/// Reconstruct the complete reviewed layer from its whole historical preimage.
fn with_module_selfhost(mut original: Value) -> Value {
	let name = original["name"].as_str().unwrap().to_owned();
	let Some(suffix) = module_selfhost_suffix(&name) else {
		return original;
	};
	let description = original["description"]
		.as_str()
		.expect("module selfhost description preimage");
	original["description"] = json!(format!("{description}{suffix}"));
	if name == "hia_candidate" {
		return original;
	}
	let previous = original["outputSchema"]["properties"]["result"].clone();
	assert!(
		previous["properties"].is_object()
			&& previous["properties"]
				.get("module_selfhost_profile")
				.is_none(),
		"module selfhost result preimage"
	);
	let result = &mut original["outputSchema"]["properties"]["result"];
	result["properties"]["module_selfhost_profile"] = json!({"const": MODULE_SELFHOST_PROFILE});
	let mut properties = json!({
		"target_triple": {"const": "x86_64-unknown-linux-gnu"},
		"object_format": {"const": "elf"}
	});
	if name == "hia_emit" {
		result["properties"]["codegen_backend"]["enum"]
			.as_array_mut()
			.expect("module selfhost backend preimage")
			.push(json!("hia-selfhost-module"));
		properties["codegen_backend"] = json!({"const": "hia-selfhost-module"});
		properties["linker_used"] = json!({"const": false});
	} else {
		assert_eq!(name, "hia_verify");
		properties["subject"] = json!({
			"type": "object", "properties": {"kind": {"const": "core"}},
			"required": ["kind"], "additionalProperties": false
		});
		properties["checks"] = json!({
			"maxItems": 1,
			"items": {"properties": {
				"claim": {"const": "core_admission"},
				"subject": {"properties": {
					"kind": {"const": "core"}, "base_program": {"const": null},
					"base_core_sha256": {"const": null}
				}},
				"checker": {"properties": {"method": {"const": "core_admission"}}}
			}}
		});
	}
	result["allOf"] = json!([{
		"if": {"required": ["module_selfhost_profile"]},
		"then": {
			"required": ["module_selfhost_profile", "target_triple", "object_format"],
			"properties": properties,
			"not": {"anyOf": [
				{"required": ["hosted_scalar_object_profile"]},
				{"required": ["hosted_scalar_object_owner_profile"]},
				{"required": ["hosted_scalar_object_proof_profile"]},
				{"required": ["selfhost_delivery_profile"]},
				{"required": ["typed_scalar_workspace_profile"]},
				{"required": ["complete_pipeline_source_profile"]}
			]}
		},
		"else": previous
	}]);
	original
}

/// No field is discarded until the complete typed forward relation is equal.
fn without_module_selfhost(actual: Value) -> Value {
	let name = actual["name"].as_str().unwrap();
	let Some(suffix) = module_selfhost_suffix(name) else {
		return actual;
	};
	let description = actual["description"]
		.as_str()
		.expect("module selfhost description type");
	assert_eq!(
		description.matches(suffix).count(),
		1,
		"module selfhost description count"
	);
	let prefix = description
		.strip_suffix(suffix)
		.expect("module selfhost description suffix");
	let mut original = actual.clone();
	original["description"] = json!(prefix);
	if name == "hia_verify" || name == "hia_emit" {
		let branches = actual["outputSchema"]["properties"]["result"]["allOf"]
			.as_array()
			.expect("module selfhost result branches");
		assert_eq!(branches.len(), 1, "module selfhost result branch count");
		assert!(
			branches[0]["else"].is_object(),
			"module selfhost complete else preimage"
		);
		original["outputSchema"]["properties"]["result"] = branches[0]["else"].clone();
	}
	assert_eq!(
		canonical(&actual),
		canonical(&with_module_selfhost(original.clone())),
		"module selfhost complete typed layer"
	);
	original
}

fn without_module_selfhost_catalog(mut current: Value) -> Value {
	for tool in current["tools"].as_array_mut().unwrap() {
		*tool = without_module_selfhost(tool.clone());
	}
	current
}

fn with_module_selfhost_catalog(mut previous: Value) -> Value {
	for tool in previous["tools"].as_array_mut().unwrap() {
		*tool = with_module_selfhost(tool.clone());
	}
	previous
}

/// Test-only inverse; neither a retained owner nor a production schema change.
pub(crate) fn restore_pre_migration_catalog(mut current: Value) -> Value {
	current = without_module_selfhost_catalog(current);
	let tools = current["tools"].as_array_mut().unwrap();
	assert_eq!(tools.len(), 12, "complete current tool count");
	assert_eq!(
		tools
			.iter()
			.filter(|tool| tool["name"] == "hia_candidate")
			.count(),
		1
	);
	let candidate = tools
		.iter_mut()
		.find(|tool| tool["name"] == "hia_candidate")
		.unwrap();
	assert_eq!(
		candidate["description"],
		json!(MIGRATION_DESCRIPTION),
		"migration description"
	);
	let branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
		.as_array_mut()
		.unwrap();
	// Remove only the exact final resource variant before applying the
	// unchanged three-migration and word64 inverses to the whole catalog.
	assert_eq!(branches.len(), 6, "migration branch count");
	assert_eq!(
		canonical(&branches[5]),
		canonical(&resource_migration_branch()),
		"unreviewed resource migration declaration"
	);
	branches.pop();
	assert_eq!(branches.len(), 5, "migration branch count");
	assert_eq!(
		&branches[2..],
		migration_branches().as_slice(),
		"unreviewed migration declaration"
	);
	branches.truncate(2);
	candidate["description"] = json!(ORIGINAL_DESCRIPTION);
	assert_eq!(
		sha256(&canonical(candidate)),
		ORIGINAL_CANDIDATE_SHA256,
		"pre-migration candidate identity"
	);
	assert_eq!(
		tools
			.iter()
			.filter(|tool| tool["name"] == "hia_verify")
			.count(),
		1,
		"complete current verify count"
	);
	for tool in tools.iter_mut() {
		*tool = restore_pre_word64_validation(tool.clone());
	}
	assert_eq!(
		sha256(&canonical(&current)),
		ORIGINAL_CANONICAL_SHA256,
		"pre-migration complete catalog identity"
	);
	current
}

fn checked_pair(current: &[u8], pair: &Value) -> Value {
	assert_eq!(
		pair["schema"],
		json!("hepta.runtime.source-pair.v1"),
		"source-pair schema"
	);
	assert_eq!(
		pair["tool_count"].as_u64(),
		Some(12),
		"source-pair tool count"
	);
	assert_eq!(
		pair["catalog_bytes"].as_u64(),
		Some(current.len() as u64),
		"source-pair catalog bytes"
	);
	let digest = sha256(current);
	assert_eq!(
		pair["catalog_sha256"].as_str(),
		Some(digest.as_str()),
		"source-pair catalog SHA"
	);
	assert_eq!(
		pair["default_worker_installation"]["catalog_sha256"].as_str(),
		Some(digest.as_str()),
		"default Worker catalog SHA"
	);
	let catalog: Value = serde_json::from_slice(current).unwrap();
	restore_pre_migration_catalog(catalog.clone());
	catalog
}

/// Current pins use the existing author-owned source-pair manifest. The entire
/// semantic inverse stays fixed to the independently captured original.
pub(crate) fn reviewed_default_catalog() -> Value {
	let pair: Value =
		serde_json::from_slice(include_bytes!("../../config/hia-source-pair.json")).unwrap();
	checked_pair(include_bytes!("hia_tool_catalog.json"), &pair)
}

pub(crate) fn reviewed_default_catalog_sha256() -> String {
	reviewed_default_catalog();
	sha256(include_bytes!("hia_tool_catalog.json"))
}

fn refusal(value: Value, reason: &str) {
	let value = with_module_selfhost_catalog(value);
	let error = std::panic::catch_unwind(|| restore_pre_migration_catalog(value))
		.expect_err("changed catalog was admitted");
	let message = if let Some(message) = error.downcast_ref::<String>() {
		message.as_str()
	} else {
		error.downcast_ref::<&str>().copied().unwrap_or("")
	};
	assert!(
		message.contains(reason),
		"wrong rejection boundary: {message}"
	);
}

#[test]
fn current_migrations_preserve_the_complete_pre_migration_catalog() {
	let current = reviewed_default_catalog();
	let restored = restore_pre_migration_catalog(current.clone());
	assert_eq!(sha256(&canonical(&restored)), ORIGINAL_CANONICAL_SHA256);
	assert_eq!(canonical(&restored).len(), 157350);
	for (actual, original) in current["tools"]
		.as_array()
		.unwrap()
		.iter()
		.zip(restored["tools"].as_array().unwrap())
	{
		assert_eq!(actual["name"], original["name"]);
		if actual["name"] != "hia_candidate" {
			assert_eq!(
				restore_pre_word64_validation(without_module_selfhost(actual.clone())),
				*original
			);
		}
	}
}

#[test]
fn migration_inverse_rejects_changed_adapter_mapping_and_artifact_schemas() {
	let baseline = without_module_selfhost_catalog(reviewed_default_catalog());
	for index in 2..5 {
		for mutation in [
			"missing_map",
			"map_type",
			"map_required",
			"nested_map",
			"source_identity",
			"adapter",
			"target",
			"legacy_profile",
			"integer_additional",
			"extra_branch",
		] {
			let mut current = baseline.clone();
			let candidate = current["tools"]
				.as_array_mut()
				.unwrap()
				.iter_mut()
				.find(|tool| tool["name"] == "hia_candidate")
				.unwrap();
			let branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
				.as_array_mut()
				.unwrap();
			let branch = &mut branches[index];
			match mutation {
				"missing_map" => {
					branch["properties"]
						.as_object_mut()
						.unwrap()
						.remove("source_map");
				}
				"map_type" => branch["properties"]["source_map"] = json!({"type":"integer"}),
				"map_required" => branch["required"]
					.as_array_mut()
					.unwrap()
					.push(json!("source_map")),
				"nested_map" => {
					branch["properties"]["source"]["properties"]["source_map"] =
						json!({"type":"boolean"})
				}
				"source_identity" => {
					branch["properties"]["source"]["properties"]["sha256"]["pattern"] = json!(".*")
				}
				"adapter" => branch["properties"]["adapter"]["const"] = json!("unreviewed"),
				"target" => {
					branch["properties"]["target_core_schema"]["const"] =
						json!("hepta.hia.program.v8")
				}
				"legacy_profile" => {
					branch["properties"]["legacy_profile"] = json!({"type":"string"})
				}
				"integer_additional" => branch["additionalProperties"] = json!(0),
				"extra_branch" => {
					let extra = branch.clone();
					branches.push(extra);
				}
				_ => unreachable!(),
			}
			refusal(
				current,
				if mutation == "extra_branch" {
					"migration branch count"
				} else {
					"unreviewed migration declaration"
				},
			);
		}
	}
}

#[test]
fn migration_inverse_cannot_hide_changes_in_old_candidate_or_other_tools() {
	let baseline = without_module_selfhost_catalog(reviewed_default_catalog());
	for mutation in [
		"import_format",
		"patch_schema",
		"nested_map",
		"result_schema",
		"annotation",
		"new_property",
		"other_tool",
		"source_scope",
	] {
		let mut current = baseline.clone();
		let candidate = current["tools"]
			.as_array_mut()
			.unwrap()
			.iter_mut()
			.find(|tool| tool["name"] == "hia_candidate")
			.unwrap();
		match mutation {
			"import_format" => candidate["inputSchema"]["properties"]["change"]["oneOf"][0]
				["properties"]["format"]["enum"]
				.as_array_mut()
				.unwrap()
				.push(json!("unreviewed")),
			"patch_schema" => candidate["inputSchema"]["properties"]["change"]["oneOf"][1]
				["properties"]["patch_schema"]["enum"]
				.as_array_mut()
				.unwrap()
				.push(json!("hepta.hia.patch.v3")),
			"nested_map" => {
				candidate["inputSchema"]["properties"]["change"]["oneOf"][1]["properties"]
					["patch"]["properties"]["source_map"] = json!({"type":"boolean"})
			}
			"result_schema" => candidate["outputSchema"]["additionalProperties"] = json!(0),
			"annotation" => candidate["annotations"]["readOnlyHint"] = json!(0),
			"new_property" => {
				candidate["inputSchema"]["properties"]["source_map"] = json!({"type":"boolean"})
			}
			"other_tool" => current["tools"][0]["description"] = json!("unreviewed"),
			"source_scope" => current["source_scope"]["unreviewed"] = json!(false),
			_ => unreachable!(),
		}
		refusal(
			current,
			if matches!(mutation, "other_tool" | "source_scope") {
				"pre-migration complete catalog identity"
			} else {
				"pre-migration candidate identity"
			},
		);
	}
}

#[test]
fn migration_inverse_requires_exact_description_and_branch_order() {
	let baseline = without_module_selfhost_catalog(reviewed_default_catalog());
	for mutation in [
		"description",
		"old_description",
		"reordered",
		"missing",
		"duplicate",
	] {
		let mut current = baseline.clone();
		let candidate = current["tools"]
			.as_array_mut()
			.unwrap()
			.iter_mut()
			.find(|tool| tool["name"] == "hia_candidate")
			.unwrap();
		if mutation == "description" {
			candidate["description"] = json!(format!("{MIGRATION_DESCRIPTION} "));
		} else if mutation == "old_description" {
			candidate["description"] = json!(ORIGINAL_DESCRIPTION);
		} else {
			let branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
				.as_array_mut()
				.unwrap();
			match mutation {
				"reordered" => branches.swap(2, 3),
				"missing" => {
					branches.pop();
				}
				"duplicate" => branches[3] = branches[2].clone(),
				_ => unreachable!(),
			}
		}
		refusal(
			current,
			match mutation {
				"description" | "old_description" => "migration description",
				"missing" => "migration branch count",
				_ => "unreviewed migration declaration",
			},
		);
	}
}

#[test]
fn current_catalog_source_pair_pin_and_worker_pin_are_checked() {
	let raw = include_bytes!("hia_tool_catalog.json");
	let original: Value =
		serde_json::from_slice(include_bytes!("../../config/hia-source-pair.json")).unwrap();
	checked_pair(raw, &original);
	for mutation in [
		"schema",
		"tool_count",
		"bytes",
		"bytes_type",
		"catalog_sha256",
		"worker_catalog_sha256",
	] {
		let mut pair = original.clone();
		match mutation {
			"schema" => pair["schema"] = json!("unreviewed"),
			"tool_count" => pair["tool_count"] = json!(11),
			"bytes" => pair["catalog_bytes"] = json!(raw.len() - 1),
			"bytes_type" => pair["catalog_bytes"] = json!(true),
			"catalog_sha256" => pair["catalog_sha256"] = json!("0".repeat(64)),
			"worker_catalog_sha256" => {
				pair["default_worker_installation"]["catalog_sha256"] = json!("0".repeat(64))
			}
			_ => unreachable!(),
		}
		let error = std::panic::catch_unwind(|| checked_pair(raw, &pair))
			.expect_err("changed source-pair pin was admitted");
		let message = if let Some(message) = error.downcast_ref::<String>() {
			message.as_str()
		} else {
			error.downcast_ref::<&str>().copied().unwrap_or("")
		};
		let expected = match mutation {
			"schema" => "source-pair schema",
			"tool_count" => "source-pair tool count",
			"bytes" | "bytes_type" => "source-pair catalog bytes",
			"catalog_sha256" => "source-pair catalog SHA",
			_ => "default Worker catalog SHA",
		};
		assert!(
			message.contains(expected),
			"wrong rejection boundary: {message}"
		);
	}
}

#[test]
fn migrations_are_current_schema_only_and_never_extend_retained_views() {
	reviewed_default_catalog();
	for (adapter, target) in [
		("upgrade_core_to_v6", "hepta.hia.program.v6"),
		("upgrade_core_to_v7", "hepta.hia.program.v7"),
		("import_legacy_composite_v2", "hepta.hia.program.v6"),
		("upgrade_core_v8_to_v9", "hepta.hia.program.v9"),
	] {
		for source_map in [None, Some(false), Some(true)] {
			let mut request = json!({
				"catalog_sha256":catalog_sha256(),"context":{"id":"context","sha256":"a".repeat(64)},"request_key":"explicit-migration",
				"change":{"kind":"migrate","adapter":adapter,"source":{"id":"source","sha256":"b".repeat(64),"uri":"hia://artifacts/source"},"target_core_schema":target}
			});
			if let Some(value) = source_map {
				request["change"]["source_map"] = json!(value);
			}
			assert_eq!(
				ContractView::current()
					.validate_input("hia_candidate", &request)
					.is_ok(),
				!C703_CONTRACT_SELECTED
			);
			for digest in [
				RETAINED_12D_SHA256,
				RETAINED_676_SHA256,
				RETAINED_B23_SHA256,
			] {
				if C703_CONTRACT_SELECTED {
					assert!(ContractView::for_retained_owner(digest).is_err());
				} else {
					let retained = ContractView::for_retained_owner(digest).unwrap();
					request["catalog_sha256"] = json!(digest);
					assert!(retained.validate_input("hia_candidate", &request).is_err());
					request["catalog_sha256"] = json!(catalog_sha256());
				}
			}
		}
	}
}

#[test]
fn word64_inverse_preserves_live_catalog_and_exact_historical_identity() {
	let current = reviewed_default_catalog();
	let original = canonical(&current);
	let restored = restore_pre_migration_catalog(current.clone());
	assert_eq!(canonical(&current), original);
	assert_eq!(sha256(&canonical(&restored)), ORIGINAL_CANONICAL_SHA256);
	assert_eq!(canonical(&restored).len(), 157350);
	let live_verify = without_module_selfhost(
		current["tools"]
			.as_array()
			.unwrap()
			.iter()
			.find(|tool| tool["name"] == "hia_verify")
			.unwrap()
			.clone(),
	);
	let historical_verify = restored["tools"]
		.as_array()
		.unwrap()
		.iter()
		.find(|tool| tool["name"] == "hia_verify")
		.unwrap();
	for pointer in WORD64_CHECKER_ENUMS {
		assert_eq!(
			live_verify
				.pointer(pointer)
				.unwrap()
				.as_array()
				.unwrap()
				.iter()
				.filter(|value| **value == WORD64_VALIDATION_METHOD)
				.count(),
			1
		);
		assert!(!historical_verify
			.pointer(pointer)
			.unwrap()
			.as_array()
			.unwrap()
			.iter()
			.any(|value| *value == WORD64_VALIDATION_METHOD));
	}
	assert_eq!(
		restore_pre_word64_validation(live_verify.clone()),
		*historical_verify
	);
}

#[test]
fn word64_inverse_refuses_missing_duplicate_misplaced_and_malformed_members() {
	let baseline = without_module_selfhost_catalog(reviewed_default_catalog());
	for pointer in WORD64_CHECKER_ENUMS {
		for mutation in [
			"missing",
			"duplicate",
			"misplaced",
			"wrong_method",
			"wrong_type",
		] {
			let mut current = baseline.clone();
			let verify = current["tools"]
				.as_array_mut()
				.unwrap()
				.iter_mut()
				.find(|tool| tool["name"] == "hia_verify")
				.unwrap();
			let methods = verify.pointer_mut(pointer).unwrap().as_array_mut().unwrap();
			let index = methods
				.iter()
				.position(|value| *value == WORD64_VALIDATION_METHOD)
				.unwrap();
			match mutation {
				"missing" => {
					methods.remove(index);
				}
				"duplicate" => methods.insert(index, json!(WORD64_VALIDATION_METHOD)),
				"misplaced" => {
					let value = methods.remove(index);
					methods.insert(0, value);
				}
				"wrong_method" => methods[index] = json!("unreviewed_word64_checker"),
				"wrong_type" => methods[index] = json!(true),
				_ => unreachable!(),
			}
			refusal(
				current,
				if mutation == "misplaced" {
					"word64 checker order"
				} else {
					"word64 checker member count"
				},
			);
		}
		let mut current = baseline.clone();
		let verify = current["tools"]
			.as_array_mut()
			.unwrap()
			.iter_mut()
			.find(|tool| tool["name"] == "hia_verify")
			.unwrap();
		*verify.pointer_mut(pointer).unwrap() = json!({"not": "an enum"});
		refusal(current, "word64 checker enum");
	}
}

#[test]
fn word64_inverse_cannot_hide_unrelated_verify_or_catalog_changes() {
	let baseline = without_module_selfhost_catalog(reviewed_default_catalog());
	for mutation in [
		"extra_method",
		"extra_output",
		"duplicate_verify",
		"missing_verify",
	] {
		let mut current = baseline.clone();
		let tools = current["tools"].as_array_mut().unwrap();
		let index = tools
			.iter()
			.position(|tool| tool["name"] == "hia_verify")
			.unwrap();
		match mutation {
			"extra_method" => tools[index]
				.pointer_mut(WORD64_CHECKER_ENUMS[0])
				.unwrap()
				.as_array_mut()
				.unwrap()
				.push(json!("unreviewed_checker")),
			"extra_output" => {
				tools[index]["outputSchema"]["properties"]["result"]["properties"]["unreviewed"] =
					json!({"type": "boolean"})
			}
			"duplicate_verify" => {
				let other = tools
					.iter()
					.position(|tool| tool["name"] == "hia_read")
					.unwrap();
				tools[other] = tools[index].clone();
			}
			"missing_verify" => tools[index]["name"] = json!("unreviewed_tool"),
			_ => unreachable!(),
		}
		refusal(
			current,
			if matches!(mutation, "duplicate_verify" | "missing_verify") {
				"complete current verify count"
			} else {
				"pre-migration complete catalog identity"
			},
		);
	}
}

#[test]
fn resource_migration_inverse_rejects_unreviewed_members_types_and_order() {
	let baseline = without_module_selfhost_catalog(reviewed_default_catalog());
	for mutation in [
		"missing",
		"duplicate",
		"reordered",
		"duplicate_in_old_slot",
		"kind",
		"adapter",
		"target",
		"legacy_profile",
		"missing_map",
		"map_type",
		"map_required",
		"source_identity",
		"source_id",
		"source_required_order",
		"source_extra",
		"outer_additional_integer",
		"source_additional_integer",
		"extra_property",
		"extra_branch_key",
		"required_missing",
		"required_order",
	] {
		let mut current = baseline.clone();
		let candidate = current["tools"]
			.as_array_mut()
			.unwrap()
			.iter_mut()
			.find(|tool| tool["name"] == "hia_candidate")
			.unwrap();
		let branches = candidate["inputSchema"]["properties"]["change"]["oneOf"]
			.as_array_mut()
			.unwrap();
		match mutation {
			"missing" => {
				branches.pop();
			}
			"duplicate" => branches.push(branches[5].clone()),
			"reordered" => branches.swap(4, 5),
			"duplicate_in_old_slot" => branches[4] = branches[5].clone(),
			_ => {
				let branch = &mut branches[5];
				match mutation {
					"kind" => branch["properties"]["kind"]["const"] = json!("patch"),
					"adapter" => branch["properties"]["adapter"]["const"] = json!("unreviewed"),
					"target" => {
						branch["properties"]["target_core_schema"]["const"] =
							json!("hepta.hia.program.v8")
					}
					"legacy_profile" => {
						branch["properties"]["legacy_profile"] = json!({"type":"string"})
					}
					"missing_map" => {
						branch["properties"]
							.as_object_mut()
							.unwrap()
							.remove("source_map");
					}
					"map_type" => branch["properties"]["source_map"] = json!({"type":"integer"}),
					"map_required" => branch["required"]
						.as_array_mut()
						.unwrap()
						.push(json!("source_map")),
					"source_identity" => {
						branch["properties"]["source"]["properties"]["sha256"]["pattern"] =
							json!(".*")
					}
					"source_id" => {
						branch["properties"]["source"]["properties"]["id"]["pattern"] = json!(".*")
					}
					"source_required_order" => branch["properties"]["source"]["required"]
						.as_array_mut()
						.unwrap()
						.swap(0, 1),
					"source_extra" => {
						branch["properties"]["source"]["properties"]["unreviewed"] =
							json!({"type":"boolean"})
					}
					"outer_additional_integer" => branch["additionalProperties"] = json!(0),
					"source_additional_integer" => {
						branch["properties"]["source"]["additionalProperties"] = json!(0)
					}
					"extra_property" => {
						branch["properties"]["unreviewed"] = json!({"type":"boolean"})
					}
					"extra_branch_key" => branch["unreviewed"] = json!(false),
					"required_missing" => {
						branch["required"].as_array_mut().unwrap().pop();
					}
					"required_order" => branch["required"].as_array_mut().unwrap().swap(0, 1),
					_ => unreachable!(),
				}
			}
		}
		refusal(
			current,
			match mutation {
				"missing" | "duplicate" => "migration branch count",
				"duplicate_in_old_slot" => "unreviewed migration declaration",
				_ => "unreviewed resource migration declaration",
			},
		);
	}
}

#[test]
fn current_resource_migration_rejects_changed_live_request_without_retained_authority() {
	reviewed_default_catalog();
	let baseline = json!({
		"catalog_sha256":catalog_sha256(),
		"context":{"id":"context","sha256":"a".repeat(64)},
		"request_key":"explicit-resource-migration",
		"change":{
			"kind":"migrate","adapter":"upgrade_core_v8_to_v9",
			"source":{"id":"source","sha256":"b".repeat(64),"uri":"hia://artifacts/source"},
			"target_core_schema":"hepta.hia.program.v9"
		}
	});
	assert_eq!(
		ContractView::current()
			.validate_input("hia_candidate", &baseline)
			.is_ok(),
		!C703_CONTRACT_SELECTED
	);
	for mutation in ["adapter", "target", "legacy", "map_type", "source", "extra"] {
		let mut request = baseline.clone();
		match mutation {
			"adapter" => request["change"]["adapter"] = json!("unreviewed"),
			"target" => request["change"]["target_core_schema"] = json!("hepta.hia.program.v8"),
			"legacy" => request["change"]["legacy_profile"] = json!("unreviewed"),
			"map_type" => request["change"]["source_map"] = json!(0),
			"source" => request["change"]["source"]["sha256"] = json!("unreviewed"),
			"extra" => request["change"]["unreviewed"] = json!(false),
			_ => unreachable!(),
		}
		assert!(ContractView::current()
			.validate_input("hia_candidate", &request)
			.is_err());
	}
	for digest in [
		RETAINED_12D_SHA256,
		RETAINED_676_SHA256,
		RETAINED_B23_SHA256,
	] {
		if C703_CONTRACT_SELECTED {
			assert!(ContractView::for_retained_owner(digest).is_err());
		} else {
			let mut request = baseline.clone();
			request["catalog_sha256"] = json!(digest);
			assert!(ContractView::for_retained_owner(digest)
				.unwrap()
				.validate_input("hia_candidate", &request)
				.is_err());
		}
	}
}

/// Feed the complete live layer to the same inverse used by retained controls.
fn module_refusal(value: Value, reason: &str) {
	let error = std::panic::catch_unwind(|| restore_pre_migration_catalog(value))
		.expect_err("changed module catalog was admitted");
	let message = if let Some(message) = error.downcast_ref::<String>() {
		message.as_str()
	} else {
		error.downcast_ref::<&str>().copied().unwrap_or("")
	};
	assert!(
		message.contains(reason),
		"wrong module rejection boundary: {message}"
	);
}

#[test]
fn module_selfhost_inverse_preserves_complete_live_and_historical_catalogs() {
	let current = reviewed_default_catalog();
	let before = canonical(&current);
	let previous = without_module_selfhost_catalog(current.clone());
	assert_eq!(canonical(&previous).len(), 160545);
	assert_eq!(sha256(&canonical(&previous)), PRE_MODULE_CANONICAL_SHA256);
	assert_eq!(
		canonical(&with_module_selfhost_catalog(previous.clone())),
		before
	);
	assert_eq!(canonical(&current), before);
	for (actual, old) in current["tools"]
		.as_array()
		.unwrap()
		.iter()
		.zip(previous["tools"].as_array().unwrap())
	{
		assert_eq!(actual["name"], old["name"]);
		assert_eq!(without_module_selfhost(actual.clone()), *old);
		assert_eq!(with_module_selfhost(old.clone()), *actual);
		if module_selfhost_suffix(actual["name"].as_str().unwrap()).is_none() {
			assert_eq!(actual, old);
		}
	}
	let restored = restore_pre_migration_catalog(current.clone());
	assert_eq!(sha256(&canonical(&restored)), ORIGINAL_CANONICAL_SHA256);
	assert_eq!(canonical(&restored).len(), 157350);
	assert_eq!(canonical(&current), before);
}

#[test]
fn module_selfhost_inverse_rejects_description_type_extent_and_order() {
	let baseline = reviewed_default_catalog();
	for name in ["hia_candidate", "hia_verify", "hia_emit"] {
		let index = baseline["tools"]
			.as_array()
			.unwrap()
			.iter()
			.position(|tool| tool["name"] == name)
			.unwrap();
		let description = baseline["tools"][index]["description"].as_str().unwrap();
		let suffix = module_selfhost_suffix(name).unwrap();
		let prefix = description.strip_suffix(suffix).unwrap();
		for changed in [
			json!(prefix),
			json!(format!("{description}{suffix}")),
			json!(format!("{suffix}{prefix}")),
			json!(format!("{description} ")),
			json!(format!("{prefix}{suffix}!")),
			json!(true),
			json!(1),
			Value::Null,
		] {
			let mut current = baseline.clone();
			current["tools"][index]["description"] = changed;
			let before = canonical(&current);
			module_refusal(current.clone(), "module selfhost description");
			assert_eq!(canonical(&current), before);
		}
	}
}

#[test]
fn module_selfhost_inverse_rejects_complete_typed_result_and_scope_drift() {
	let baseline = reviewed_default_catalog();
	for name in ["hia_verify", "hia_emit"] {
		let index = baseline["tools"]
			.as_array()
			.unwrap()
			.iter()
			.position(|tool| tool["name"] == name)
			.unwrap();
		let common = [
			"missing_wrapper",
			"duplicate_wrapper",
			"extra_branch",
			"if_selector",
			"profile",
			"required",
			"required_order",
			"target",
			"format",
			"exclusion",
			"exclusion_order",
			"exclusion_extra",
			"outer_false_is_zero",
			"extra_result",
			"old_else",
		];
		let specific: &[&str] = if name == "hia_verify" {
			&[
				"count_true_is_one",
				"subject",
				"subject_false_is_zero",
				"claim",
				"checker",
				"base",
			]
		} else {
			&["backend", "linker_false_is_zero", "extra_backend"]
		};
		for mutation in common.iter().chain(specific.iter()) {
			let mut current = baseline.clone();
			let result = &mut current["tools"][index]["outputSchema"]["properties"]["result"];
			match *mutation {
				"missing_wrapper" => {
					result.as_object_mut().unwrap().remove("allOf");
				}
				"duplicate_wrapper" => {
					let branch = result["allOf"][0].clone();
					result["allOf"].as_array_mut().unwrap().push(branch);
				}
				"extra_branch" => result["allOf"][0]["unreviewed"] = json!(false),
				"if_selector" => {
					result["allOf"][0]["if"]["required"] =
						json!(["complete_pipeline_source_profile"])
				}
				"profile" => {
					result["properties"]["module_selfhost_profile"]["const"] = json!("unreviewed")
				}
				"required" => {
					result["allOf"][0]["then"]["required"]
						.as_array_mut()
						.unwrap()
						.remove(1);
				}
				"required_order" => result["allOf"][0]["then"]["required"]
					.as_array_mut()
					.unwrap()
					.reverse(),
				"target" => {
					result["allOf"][0]["then"]["properties"]["target_triple"]["const"] =
						json!("aarch64-unknown-linux-gnu")
				}
				"format" => {
					result["allOf"][0]["then"]["properties"]["object_format"]["const"] =
						json!("macho")
				}
				"exclusion" => {
					result["allOf"][0]["then"]["not"]["anyOf"]
						.as_array_mut()
						.unwrap()
						.pop();
				}
				"exclusion_order" => result["allOf"][0]["then"]["not"]["anyOf"]
					.as_array_mut()
					.unwrap()
					.reverse(),
				"exclusion_extra" => result["allOf"][0]["then"]["not"]["anyOf"]
					.as_array_mut()
					.unwrap()
					.push(json!({"required":["unreviewed"]})),
				"outer_false_is_zero" => result["additionalProperties"] = json!(0),
				"extra_result" => result["properties"]["unreviewed"] = json!({"type":"boolean"}),
				"old_else" => result["allOf"][0]["else"]["additionalProperties"] = json!(0),
				"count_true_is_one" => {
					result["allOf"][0]["then"]["properties"]["checks"]["maxItems"] = json!(true)
				}
				"subject" => {
					result["allOf"][0]["then"]["properties"]["subject"]["properties"]["kind"]
						["const"] = json!("native")
				}
				"subject_false_is_zero" => {
					result["allOf"][0]["then"]["properties"]["subject"]["additionalProperties"] =
						json!(0)
				}
				"claim" => {
					result["allOf"][0]["then"]["properties"]["checks"]["items"]["properties"]
						["claim"]["const"] = json!("behavior_equivalence")
				}
				"checker" => {
					result["allOf"][0]["then"]["properties"]["checks"]["items"]["properties"]
						["checker"]["properties"]["method"]["const"] =
						json!("independent_scalar_call_core_equivalence")
				}
				"base" => {
					result["allOf"][0]["then"]["properties"]["checks"]["items"]["properties"]
						["subject"]["properties"]["base_program"]["const"] = json!(false)
				}
				"backend" => {
					result["allOf"][0]["then"]["properties"]["codegen_backend"]["const"] =
						json!("hia-direct")
				}
				"linker_false_is_zero" => {
					result["allOf"][0]["then"]["properties"]["linker_used"]["const"] = json!(0)
				}
				"extra_backend" => result["properties"]["codegen_backend"]["enum"]
					.as_array_mut()
					.unwrap()
					.push(json!("unreviewed")),
				_ => unreachable!(),
			}
			let before = canonical(&current);
			module_refusal(current.clone(), "module selfhost");
			assert_eq!(canonical(&current), before);
		}
	}
}

#[test]
fn module_selfhost_inverse_cannot_launder_prior_or_unrelated_catalog_changes() {
	let baseline = reviewed_default_catalog();
	for mutation in [
		"other_tool",
		"prior_description",
		"input",
		"annotation",
		"old_else_false_is_zero",
		"old_else_unknown",
		"source_scope",
		"tool_order",
	] {
		let mut current = baseline.clone();
		let index = current["tools"]
			.as_array()
			.unwrap()
			.iter()
			.position(|tool| tool["name"] == "hia_emit")
			.unwrap();
		match mutation {
			"other_tool" => current["tools"][0]["description"] = json!("unreviewed"),
			"source_scope" => current["source_scope"]["unreviewed"] = json!(false),
			"tool_order" => current["tools"].as_array_mut().unwrap().swap(0, 1),
			_ => {
				let mut previous = without_module_selfhost(current["tools"][index].clone());
				match mutation {
					"prior_description" => {
						previous["description"] = json!(format!(
							"{} unreviewed",
							previous["description"].as_str().unwrap()
						))
					}
					"input" => previous["inputSchema"]["additionalProperties"] = json!(0),
					"annotation" => previous["annotations"]["readOnlyHint"] = json!(0),
					"old_else_false_is_zero" => {
						previous["outputSchema"]["properties"]["result"]["additionalProperties"] =
							json!(0)
					}
					"old_else_unknown" => {
						previous["outputSchema"]["properties"]["result"]["properties"]
							["unreviewed"] = json!({"type":"boolean"})
					}
					_ => unreachable!(),
				}
				// Even a wholly consistent new wrapper cannot authorize a changed old schema.
				current["tools"][index] = with_module_selfhost(previous);
			}
		}
		let before = canonical(&current);
		module_refusal(current.clone(), "pre-migration complete catalog identity");
		assert_eq!(canonical(&current), before);
	}
}
