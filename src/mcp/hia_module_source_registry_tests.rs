// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::{json, Value};

fn changed_registry(change: impl FnOnce(&mut Value)) -> (Vec<u8>, Vec<u8>) {
	let mut registry: Value = serde_json::from_slice(REGISTRY).unwrap();
	change(&mut registry);
	let raw = serde_json::to_vec(&registry).unwrap();
	let mut pair: Value = serde_json::from_slice(SOURCE_PAIR).unwrap();
	pair["language_registry_sha256"] = json!(sha256(&raw));
	(raw, serde_json::to_vec(&pair).unwrap())
}

#[test]
fn original_registry_projects_every_exact_selector_without_execution_authority() {
	let available = validate_projection(REGISTRY, SOURCE_PAIR, RELEASE_PAIR).unwrap();
	let registry: Value = serde_json::from_slice(REGISTRY).unwrap();
	let rows = registry["module_build_profiles"]["profiles"]
		.as_array()
		.unwrap();
	assert_eq!(rows.len(), SelfhostModuleProfile::ALL.len());
	for ((profile, present), row) in SelfhostModuleProfile::ALL
		.into_iter()
		.zip(available)
		.zip(rows)
	{
		assert_eq!(row["profile"], profile.as_str());
		assert_eq!(row["available_in_current_source"], present);
		assert_eq!(row["installed_identity_verified"], false);
		assert_eq!(row["target_probe_performed"], false);
		assert_eq!(row["release_qualified"], false);
		assert_eq!(row["execution_authority"], false);
	}
}

#[test]
fn source_projection_refuses_a_foreign_pair_or_original_registry_digest() {
	for field in [
		"hepta_source_sha",
		"hepta_repository",
		"language_registry_sha256",
		"production_activated",
	] {
		let mut pair: Value = serde_json::from_slice(SOURCE_PAIR).unwrap();
		pair[field] = match field {
			"hepta_source_sha" => json!("0".repeat(40)),
			"language_registry_sha256" => json!("0".repeat(64)),
			"production_activated" => json!(true),
			_ => json!("foreign/Core"),
		};
		assert!(
			validate_projection(REGISTRY, &serde_json::to_vec(&pair).unwrap(), RELEASE_PAIR)
				.is_err(),
			"{field}"
		);
	}
	let mut changed = REGISTRY.to_vec();
	changed.push(b' ');
	assert!(validate_projection(&changed, SOURCE_PAIR, RELEASE_PAIR).is_err());
}

#[test]
fn source_projection_rejects_duplicate_missing_reordered_and_unknown_selectors() {
	for mutation in ["duplicate", "missing", "reordered", "unknown", "extra"] {
		let (raw, pair) = changed_registry(|registry| {
			let rows = registry["module_build_profiles"]["profiles"]
				.as_array_mut()
				.unwrap();
			match mutation {
				"duplicate" => rows[1] = rows[0].clone(),
				"missing" => {
					rows.pop();
				}
				"reordered" => rows.swap(0, 1),
				"unknown" => rows[0]["profile"] = json!("unreviewed-module-profile"),
				_ => rows.push(rows[0].clone()),
			}
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{mutation}"
		);
	}
}

#[test]
fn declarations_cannot_self_attest_installation_qualification_or_a_new_dispatch() {
	for index in 0..SelfhostModuleProfile::ALL.len() {
		for field in [
			"default_selected",
			"execution_authority",
			"general_refinement_proved",
			"installed_identity_verified",
			"target_probe_performed",
			"release_qualified",
			"whole_worker_self_hosted",
		] {
			let (raw, pair) = changed_registry(|registry| {
				registry["module_build_profiles"]["profiles"][index][field] = json!(true);
			});
			assert!(
				validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
				"{index}:{field}"
			);
		}
		for (field, value) in [
			("worker_dispatch", json!("arbitrary-command")),
			("requires_operator_manifest", json!(false)),
			("target", json!("aarch64-linux-android")),
			("kinds", json!(["object", "executable"])),
			("producer_module", json!("../foreign")),
		] {
			let (raw, pair) = changed_registry(|registry| {
				registry["module_build_profiles"]["profiles"][index][field] = value;
			});
			assert!(
				validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
				"{index}:{field}"
			);
		}
	}
}

#[test]
fn registry_wide_authority_and_duplicate_known_fields_are_refused() {
	for field in [
		"ordinary_build_core_profiles",
		"registry_grants_admission",
		"registry_grants_execution",
		"source_support_implies_installation_or_qualification",
	] {
		let (raw, pair) = changed_registry(|registry| {
			registry["module_build_profiles"][field] = json!(true);
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{field}"
		);
	}
	let original = std::str::from_utf8(REGISTRY).unwrap();
	let duplicated = original.replacen(
		"\"requires_operator_manifest\": true",
		"\"requires_operator_manifest\": true, \"requires_operator_manifest\": true",
		1,
	);
	assert_ne!(duplicated, original);
	let mut pair: Value = serde_json::from_slice(SOURCE_PAIR).unwrap();
	pair["language_registry_sha256"] = json!(sha256(duplicated.as_bytes()));
	assert!(validate_projection(
		duplicated.as_bytes(),
		&serde_json::to_vec(&pair).unwrap(),
		RELEASE_PAIR
	)
	.is_err());
}

#[test]
fn source_availability_comes_from_the_original_row_not_a_runtime_true_list() {
	for index in 0..SelfhostModuleProfile::ALL.len() {
		let (raw, pair) = changed_registry(|registry| {
			registry["module_build_profiles"]["profiles"][index]["available_in_current_source"] =
				json!(false);
		});
		let available = validate_projection(&raw, &pair, RELEASE_PAIR).unwrap();
		assert!(!available[index]);
		let original = validate_projection(REGISTRY, SOURCE_PAIR, RELEASE_PAIR).unwrap();
		for other in 0..SelfhostModuleProfile::ALL.len() {
			if other != index {
				assert_eq!(available[other], original[other]);
			}
		}
	}
}
