// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! The real rmcp catalog is part of admission; compilation alone does not build it.

use super::OctofsServer;
use crate::mcp::weight_cached_readout::Params;
use rmcp::handler::server::{common::schema_for_input, wrapper::Parameters};
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[test]
fn cached_readout_catalog_builds_and_matches_the_typed_input_schema() {
	assert!(super::RUNTIME_TOOL_NAMES.contains(&"weight_cached_readout_roundtrip"));
	let expected = schema_for_input::<Parameters<Params>>().expect("MCP root-object contract");
	let tools = OctofsServer::tool_router().list_all();
	let matching = tools
		.iter()
		.filter(|tool| tool.name == "weight_cached_readout_roundtrip")
		.collect::<Vec<_>>();
	assert_eq!(matching.len(), 1);
	assert_eq!(matching[0].input_schema, expected);
	assert!(tools
		.iter()
		.all(|tool| tool.input_schema.get("type") == Some(&json!("object"))));
	println!(
		"CACHED_CATALOG_SCHEMA_JSON={}",
		Value::Object(expected.as_ref().clone())
	);
}

#[test]
fn cached_readout_root_object_keeps_all_three_closed_variant_contracts() {
	let schema = schema_for_input::<Parameters<Params>>().unwrap();
	assert_eq!(schema.get("type"), Some(&json!("object")));
	let variants = schema
		.get("oneOf")
		.or_else(|| schema.get("anyOf"))
		.and_then(Value::as_array)
		.expect("tagged variants retained");
	assert_eq!(variants.len(), 3);
	let mut operations = BTreeSet::new();
	for variant in variants {
		assert_eq!(variant["type"], "object");
		assert_eq!(variant["additionalProperties"], false);
		let properties = variant["properties"].as_object().unwrap();
		let tag = &properties["operation"];
		let operation = tag
			.get("const")
			.and_then(Value::as_str)
			.or_else(|| {
				tag.get("enum")
					.and_then(Value::as_array)
					.filter(|values| values.len() == 1)
					.and_then(|values| values[0].as_str())
			})
			.expect("one fixed operation tag");
		operations.insert(operation);
		let required = variant["required"]
			.as_array()
			.unwrap()
			.iter()
			.map(|field| field.as_str().unwrap())
			.collect::<BTreeSet<_>>();
		let expected = if operation == "reconcile" {
			BTreeSet::from(["operation", "journal_id", "expected_intent_sha256"])
		} else {
			BTreeSet::from(["operation", "packet", "expected_implementation_sha256"])
		};
		assert_eq!(required, expected);
		assert_eq!(
			properties
				.keys()
				.map(String::as_str)
				.collect::<BTreeSet<_>>(),
			expected
		);
	}
	assert_eq!(
		operations,
		BTreeSet::from(["plan", "roundtrip", "reconcile"])
	);
}

#[test]
fn cached_readout_schema_admission_does_not_relax_serde_or_accept_caller_verdicts() {
	for operation in ["plan", "roundtrip"] {
		let request = json!({"operation":operation,"packet":{
			"manifest_path":"/synthetic/MANIFEST.json","expected_manifest_sha256":"a".repeat(64),
			"candidate_name":"direct"},"expected_implementation_sha256":"b".repeat(64)});
		let parsed: Params = serde_json::from_value(request.clone()).unwrap();
		assert_eq!(serde_json::to_value(parsed).unwrap(), request);
		let mut forged = request.clone();
		forged["caller_pass"] = json!(true);
		assert!(serde_json::from_value::<Params>(forged).is_err());
		let mut mixed = request.clone();
		mixed["journal_id"] = json!("wgj1_forbidden_mixed_operation");
		assert!(serde_json::from_value::<Params>(mixed).is_err());
		let mut extra_packet = request;
		extra_packet["packet"]["numerical_report"] = json!({"passed":true});
		assert!(serde_json::from_value::<Params>(extra_packet).is_err());
	}
	let reconcile = json!({"operation":"reconcile","journal_id":"wgj1_synthetic",
		"expected_intent_sha256":"c".repeat(64)});
	assert!(serde_json::from_value::<Params>(reconcile.clone()).is_ok());
	let mut forged = reconcile;
	forged["conditional_cached_transaction_accepted"] = json!(true);
	assert!(serde_json::from_value::<Params>(forged).is_err());
	assert!(serde_json::from_value::<Params>(json!({"operation":"unknown"})).is_err());
	for primitive in [json!(null), json!([]), json!(true), json!("roundtrip")] {
		assert!(serde_json::from_value::<Params>(primitive).is_err());
	}
}

#[test]
fn capacity_route_is_read_only_and_accepts_only_reference_identity() {
	use crate::mcp::weight_cached_readout::CapacityParams;
	let expected = schema_for_input::<Parameters<CapacityParams>>().unwrap();
	let tools = OctofsServer::tool_router().list_all();
	let tool = tools
		.iter()
		.find(|tool| tool.name == "weight_cached_readout_capacity")
		.unwrap();
	assert_eq!(tool.input_schema, expected);
	assert_eq!(
		tool.annotations.as_ref().unwrap().read_only_hint,
		Some(true)
	);
	assert_eq!(
		tool.annotations.as_ref().unwrap().destructive_hint,
		Some(false)
	);
	assert_eq!(
		tool.annotations.as_ref().unwrap().idempotent_hint,
		Some(true)
	);
	assert_eq!(
		tool.annotations.as_ref().unwrap().open_world_hint,
		Some(false)
	);
	assert!(super::RUNTIME_TOOL_NAMES.contains(&"weight_cached_readout_capacity"));
	println!(
		"CAPACITY_CATALOG_SCHEMA_JSON={}",
		Value::Object(expected.as_ref().clone())
	);
	let request = json!({"reference":{"manifest_path":"/synthetic/MANIFEST.json",
		"expected_manifest_sha256":"a".repeat(64)},"expected_implementation_sha256":"b".repeat(64)});
	assert!(serde_json::from_value::<CapacityParams>(request.clone()).is_ok());
	for forbidden in [
		"candidate_name",
		"raw_accuracy_upper",
		"passed",
		"baseline_correct",
	] {
		let mut forged = request.clone();
		forged[forbidden] = json!(true);
		assert!(serde_json::from_value::<CapacityParams>(forged).is_err());
	}
	let mut nested = request;
	nested["reference"]["candidate_name"] = json!("direct");
	assert!(serde_json::from_value::<CapacityParams>(nested).is_err());
}
