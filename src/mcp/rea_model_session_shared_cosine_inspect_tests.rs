// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Descriptor-only internal fixtures are distinct from actual original-source admission.
use super::*;

#[test]
fn shared_cosine_inspection_keeps_unmeasured_values_unknown_and_authority_empty() {
	let source = super::super::tests::synthetic_source();
	let mut map = describe(&source, &"e".repeat(64)).unwrap();
	for key in [
		"target_train_rows",
		"retained_train_rows",
		"individual_basis_array_sha256",
		"actual_parent_rank",
		"projected_norm_domain_valid",
		"quality_gain",
	] {
		assert!(map["not_measured_by_this_call"][key].is_null());
	}
	assert_eq!(
		map["authentication_scope"]["compiler_source_load_executed"],
		false
	);
	assert_eq!(map["compiler_configuration_required"], false);
	assert_eq!(map["compiler_child_spawned"], false);
	assert_eq!(map["quality_gate_verified"], false);
	assert_eq!(map["weight_write_authority"], false);
	assert_eq!(map["production_promotion"], false);
	assert_eq!(map["tensor"]["raw_parameter_words_returned"], false);
	assert_eq!(
		map["shared_parameter_consumers"],
		json!(["keys_projection", "text_projection"])
	);
	let digest = map
		.as_object_mut()
		.unwrap()
		.remove("inspection_sha256")
		.unwrap();
	assert_eq!(digest, hash(&serde_json::to_vec(&map).unwrap()));
}

#[test]
fn shared_cosine_inspection_nonfinite_statistics_refuse_instead_of_json_null() {
	let mut source = super::super::tests::synthetic_source();
	source.authenticated.head[..4].copy_from_slice(&f32::NAN.to_le_bytes());
	assert!(describe(&source, &"e".repeat(64)).is_err());
	source.authenticated.head = vec![0; 4];
	assert!(describe(&source, &"e".repeat(64)).is_err());
}
