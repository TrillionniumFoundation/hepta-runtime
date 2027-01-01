// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure schema-root controls; no Worker, owner or remote operation is executed.

use super::*;

fn failure(result: Result<()>) -> String {
	format!("{:#}", result.unwrap_err())
}

#[test]
fn root_validation_keeps_registration_and_resource_refusal_order() {
	assert_eq!(
		failure(validate_input("hia_unregistered", &Value::Null)),
		"unregistered HIA tool"
	);
	assert_eq!(
		failure(validate_output("hia_unregistered", &Value::Null)),
		"unregistered HIA result"
	);
	assert_eq!(
		failure(validate_input("hia_describe", &Value::Null)),
		"arguments: unexpected JSON type"
	);
	assert_eq!(
		failure(validate_output("hia_describe", &Value::Null)),
		"response: unexpected JSON type"
	);
	assert_eq!(
		failure(validate_input("hia_resource_read", &json!([]))),
		"resource arguments must be an object"
	);
	// Unknown authority is refused before the independently invalid URI value.
	assert_eq!(
		failure(validate_input(
			"hia_resource_read",
			&json!({"uri":false,"authority":true})
		)),
		"unknown HIA resource argument"
	);
	validate_input("hia_describe", &json!({"section":"manifest"})).unwrap();
}

#[test]
fn recursive_rules_keep_first_error_depth_boolean_and_unicode_semantics() {
	let schema = json!({
		"type":"object", "required":["z_first","a_second"], "additionalProperties":false,
		"properties":{
			"z_first":{"type":"integer","minimum":1},
			"a_second":{"type":"string","minLength":2,"maxLength":2}
		}
	});
	for value in [
		Value::Null,
		json!(false),
		json!(1),
		json!("wrong"),
		json!([]),
	] {
		assert_eq!(
			failure(check_with_catalog(catalog(), &schema, &value, "$", 0)),
			"$: unexpected JSON type"
		);
	}
	assert_eq!(
		failure(check_with_catalog(catalog(), &schema, &json!({}), "$", 0)),
		"$.z_first: required field is absent"
	);
	// All required fields are checked before a present property's wrong type.
	assert_eq!(
		failure(check_with_catalog(
			catalog(),
			&schema,
			&json!({"z_first":false}),
			"$",
			0
		)),
		"$.a_second: required field is absent"
	);
	check_with_catalog(
		catalog(),
		&schema,
		&json!({"z_first":1,"a_second":"é😀"}),
		"$",
		0,
	)
	.unwrap();
	for text in ["é", "x😀z"] {
		assert_eq!(
			failure(check_with_catalog(
				catalog(),
				&schema,
				&json!({"z_first":1,"a_second":text}),
				"$",
				0
			)),
			"$.a_second: string length is outside its bound"
		);
	}
	for selected in [json!(true), json!(false), json!(17), schema.clone()] {
		assert_eq!(
			failure(check_with_catalog(
				catalog(),
				&selected,
				&Value::Null,
				"$",
				65
			)),
			"HIA schema validation depth exceeded"
		);
	}
	check_with_catalog(catalog(), &json!(true), &Value::Null, "$", 64).unwrap();
	assert_eq!(
		failure(check_with_catalog(
			catalog(),
			&json!(false),
			&Value::Null,
			"$",
			64
		)),
		"$: value is forbidden"
	);
	assert_eq!(
		failure(check_with_catalog(
			catalog(),
			&json!(17),
			&Value::Null,
			"$",
			64
		)),
		"invalid embedded HIA schema"
	);
	let nested = json!({"type":"object","properties":{"allowed":true,"blocked":false}});
	assert_eq!(
		failure(check_with_catalog(
			catalog(),
			&nested,
			&json!({"allowed":[1,2],"blocked":0}),
			"$",
			0
		)),
		"$.blocked: value is forbidden"
	);
}

#[test]
fn every_observation_contract_keeps_immutable_arc_roots_after_validation() {
	#[cfg(not(hia_c703_native_contract))]
	assert!(ContractView::for_retained_owner(RETAINED_61325_SHA256).is_err());
	let views = std::iter::once(ContractView::current());
	#[cfg(not(hia_c703_native_contract))]
	let views = views.chain(
		[
			RETAINED_61325_SHA256,
			RETAINED_EF881_SHA256,
			RETAINED_ECBA_SHA256,
			RETAINED_967184_SHA256,
			RETAINED_4A5_SHA256,
			RETAINED_EBE_SHA256,
			RETAINED_6B68_SHA256,
			RETAINED_28673_SHA256,
			RETAINED_82F8_SHA256,
		]
		.into_iter()
		.map(|digest| {
			if digest == RETAINED_61325_SHA256 {
				ContractView::for_legacy_observation(digest).unwrap()
			} else {
				ContractView::for_retained_owner(digest).unwrap()
			}
		}),
	);
	let accepted = json!({
		"contract_version":CONTRACT_VERSION,"request_id":"immutable-root-control",
		"status":"accepted",
		"operation":{"host":"fixture","job_id":"original-job","request_sha256":"a".repeat(64),
			"report_artifact":null}
	});
	for view in views {
		let observed = view.catalog();
		for (name, schema) in &observed.tools {
			let input = Arc::clone(&schema.input);
			let output = Arc::clone(&schema.output);
			let before_input = serde_json::to_vec(input.as_ref()).unwrap();
			let before_output = serde_json::to_vec(output.as_ref()).unwrap();
			let input_owners = Arc::strong_count(&input);
			let output_owners = Arc::strong_count(&output);
			for value in [
				Value::Null,
				json!(false),
				json!(0),
				json!("wrong"),
				json!([]),
			] {
				assert_eq!(
					failure(view.validate_input(name, &value)),
					"arguments: unexpected JSON type",
					"{} {name}",
					view.sha256()
				);
				assert_eq!(
					failure(view.validate_output(name, &value)),
					"response: unexpected JSON type",
					"{} {name}",
					view.sha256()
				);
			}
			view.validate_output(name, &accepted).unwrap();
			assert!(view
				.validate_input(name, &json!({"unexpected_authority":true}))
				.is_err());
			assert!(Arc::ptr_eq(&input, &observed.tools[name].input));
			assert!(Arc::ptr_eq(&output, &observed.tools[name].output));
			assert_eq!(Arc::strong_count(&input), input_owners);
			assert_eq!(Arc::strong_count(&output), output_owners);
			assert_eq!(serde_json::to_vec(input.as_ref()).unwrap(), before_input);
			assert_eq!(serde_json::to_vec(output.as_ref()).unwrap(), before_output);
		}
	}
}
