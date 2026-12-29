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

fn changed_module_profiles_raw(change: impl FnOnce(&str) -> String) -> (Vec<u8>, Vec<u8>) {
	let registry: Value = serde_json::from_slice(REGISTRY).unwrap();
	let table = serde_json::to_string(&registry["module_build_profiles"]).unwrap();
	let changed = change(&table);
	assert_ne!(changed, table);
	let original = serde_json::to_string(&registry).unwrap();
	let member = format!("\"module_build_profiles\":{table}");
	assert_eq!(original.matches(&member).count(), 1);
	let raw = original
		.replacen(&member, &format!("\"module_build_profiles\":{changed}"), 1)
		.into_bytes();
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
			registry["module_build_profiles"][field] =
				json!(field != "ordinary_build_core_profiles");
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{field}"
		);
	}
	let (raw, pair) = changed_module_profiles_raw(|table| {
		table.replacen(
			"\"requires_operator_manifest\":true",
			"\"requires_operator_manifest\":true,\"requires_operator_manifest\":true",
			1,
		)
	});
	assert!(validate_projection(&raw, &pair, RELEASE_PAIR).is_err());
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

#[test]
fn native_core_source_count_extensions_are_required_and_selector_specific() {
	let original: Value = serde_json::from_slice(REGISTRY).unwrap();
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	for field in [
		"native_core_source_count_contracts",
		"current_native_core_build_source_count_contract",
		"current_native_core_build_arguments",
	] {
		for missing in [true, false] {
			let (raw, pair) = changed_registry(|registry| {
				let row = &mut registry["module_build_profiles"]["profiles"][index];
				if missing {
					row.as_object_mut().unwrap().remove(field);
				} else {
					row[field] = Value::Null;
				}
			});
			assert!(
				validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
				"{field}:{missing}"
			);
		}
		for other in 0..SelfhostModuleProfile::ALL.len() {
			if other == index {
				continue;
			}
			let (raw, pair) = changed_registry(|registry| {
				registry["module_build_profiles"]["profiles"][other][field] =
					original["module_build_profiles"]["profiles"][index][field].clone();
			});
			assert!(
				validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
				"{field}:{other}"
			);
		}
	}
}

#[test]
fn native_core_source_count_bounds_and_versions_cannot_relabel_a_declaration() {
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	for (version, field, wrong) in [
		(
			0,
			"schema",
			json!("hepta.audit.native-core-source-count.v2"),
		),
		(
			1,
			"schema",
			json!("hepta.audit.native-core-source-count.v1"),
		),
		(0, "cold_maximum_files", json!(2049)),
		(0, "cold_maximum_files", json!(true)),
		(1, "cold_maximum_files", json!(2048)),
		(1, "module_maximum_files", json!(2049)),
		(1, "module_maximum_files", json!(2048.0)),
		(1, "maximum_source_map_bytes", json!(1048577)),
		(1, "maximum_manifest_bytes", json!(65537)),
		(1, "maximum_source_file_bytes", json!(4194305)),
		(1, "complete_cold_capture_required", json!(false)),
		(1, "complete_cold_capture_required", json!(1)),
		(1, "source_declaration_is_qualification", json!(true)),
		(1, "generated_contract_files", json!(true)),
		(1, "generated_contract_outside_cold_member_set", Value::Null),
		(1, "module_and_cold_overlap", json!("unchecked")),
		(1, "unknown_bound", json!(2048)),
	] {
		let (raw, pair) = changed_registry(|registry| {
			registry["module_build_profiles"]["profiles"][index]
				["native_core_source_count_contracts"][version][field] = wrong;
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{version}:{field}"
		);
	}
	for mutation in [
		"reordered",
		"missing",
		"current-v1",
		"arguments-v1",
		"extra-argument",
	] {
		let (raw, pair) = changed_registry(|registry| {
			let row = &mut registry["module_build_profiles"]["profiles"][index];
			match mutation {
				"reordered" => row["native_core_source_count_contracts"]
					.as_array_mut()
					.unwrap()
					.reverse(),
				"missing" => {
					row["native_core_source_count_contracts"]
						.as_array_mut()
						.unwrap()
						.pop();
				}
				"current-v1" => {
					row["current_native_core_build_source_count_contract"] =
						json!("cold-source-members-v1")
				}
				"arguments-v1" => {
					row["current_native_core_build_arguments"][1] = json!("cold-source-members-v1")
				}
				_ => row["current_native_core_build_arguments"]
					.as_array_mut()
					.unwrap()
					.push(json!("--unchecked")),
			}
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{mutation}"
		);
	}
}

#[test]
fn duplicated_native_core_source_count_member_is_refused_even_after_rebinding() {
	let registry: Value = serde_json::from_slice(REGISTRY).unwrap();
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	let row = serde_json::to_string(&registry["module_build_profiles"]["profiles"][index]).unwrap();
	let changed_row = row.replacen(
		"\"cold_maximum_files\":2048",
		"\"cold_maximum_files\":2048,\"cold_maximum_files\":2048",
		1,
	);
	assert_ne!(row, changed_row);
	let (raw, pair) = changed_module_profiles_raw(|table| {
		assert_eq!(table.matches(&row).count(), 1);
		table.replacen(&row, &changed_row, 1)
	});
	assert!(validate_projection(&raw, &pair, RELEASE_PAIR).is_err());
}

#[test]
fn native_core_v3_counts_the_complete_capture_and_unique_support_contract() {
	let registry: Value = serde_json::from_slice(REGISTRY).unwrap();
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	let row = &registry["module_build_profiles"]["profiles"][index];
	let contracts = row["native_core_source_count_contracts"]
		.as_array()
		.unwrap();
	assert_eq!(contracts.len(), 3);
	for (index, value) in contracts.iter().enumerate() {
		let parsed: NativeCoreSourceCountContract = serde_json::from_value(value.clone()).unwrap();
		assert!(parsed.matches_reviewed_version((index + 1) as u8));
		for other in 1..=3 {
			if other != (index + 1) as u8 {
				assert!(!parsed.matches_reviewed_version(other));
			}
		}
	}
	assert_eq!(contracts[2]["complete_capture_maximum_files"], 4096);
	assert_eq!(
		contracts[2]["generated_contract_included_in_complete_capture_count"],
		true
	);
	assert_eq!(contracts[2]["module_maximum_files"], 2048);
	assert_eq!(contracts[2]["source_declaration_is_qualification"], false);
	assert_eq!(
		row["current_native_core_build_source_count_contract"],
		"module-and-cold-source-domains-v3"
	);
	validate_projection(REGISTRY, SOURCE_PAIR, RELEASE_PAIR).unwrap();
}

#[test]
fn native_core_v3_complete_capture_bounds_and_types_cannot_be_rebound() {
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	for (field, wrong) in [
		("complete_capture_maximum_files", json!(4095)),
		("complete_capture_maximum_files", json!(4097)),
		("complete_capture_maximum_files", json!(4096.0)),
		("complete_capture_maximum_files", json!(true)),
		("complete_capture_maximum_files", Value::Null),
		(
			"generated_contract_included_in_complete_capture_count",
			json!(false),
		),
		(
			"generated_contract_included_in_complete_capture_count",
			json!(1),
		),
		(
			"generated_contract_included_in_complete_capture_count",
			Value::Null,
		),
		("cold_bound", json!("complete_single_source_map_bytes")),
		("cold_maximum_files", json!(4096)),
		("generated_contract_outside_cold_member_count", json!(true)),
		("module_maximum_files", json!(4096)),
		("schema", json!("hepta.audit.native-core-source-count.v2")),
		("selection", json!("module-and-cold-source-domains-v2")),
		("generated_contract_files", json!(2)),
		("generated_contract_path", json!("other/SUPPORT.json")),
		("source_declaration_is_qualification", json!(true)),
	] {
		let (raw, pair) = changed_registry(|registry| {
			registry["module_build_profiles"]["profiles"][index]
				["native_core_source_count_contracts"][2][field] = wrong;
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{field}"
		);
	}
	for field in [
		"complete_capture_maximum_files",
		"generated_contract_included_in_complete_capture_count",
	] {
		let (raw, pair) = changed_registry(|registry| {
			registry["module_build_profiles"]["profiles"][index]
				["native_core_source_count_contracts"][2]
				.as_object_mut()
				.unwrap()
				.remove(field);
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{field}"
		);
	}
}

#[test]
fn retained_v1_and_v2_do_not_acquire_v3_count_fields() {
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	for retained in 0..2 {
		for (field, value) in [
			("complete_capture_maximum_files", json!(4096)),
			("complete_capture_maximum_files", Value::Null),
			(
				"generated_contract_included_in_complete_capture_count",
				json!(true),
			),
			(
				"generated_contract_included_in_complete_capture_count",
				json!(false),
			),
			(
				"generated_contract_included_in_complete_capture_count",
				Value::Null,
			),
		] {
			let (raw, pair) = changed_registry(|registry| {
				registry["module_build_profiles"]["profiles"][index]
					["native_core_source_count_contracts"][retained][field] = value;
			});
			assert!(
				validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
				"{retained}:{field}"
			);
		}
	}
}

#[test]
fn current_v3_cannot_downgrade_or_duplicate_an_explicit_contract() {
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	for mutation in [
		"current-v2",
		"arguments-v2",
		"complete-v2",
		"duplicate-v3",
		"swap-v2-v3",
	] {
		let (raw, pair) = changed_registry(|registry| {
			let row = &mut registry["module_build_profiles"]["profiles"][index];
			match mutation {
				"current-v2" => {
					row["current_native_core_build_source_count_contract"] =
						json!("module-and-cold-source-domains-v2")
				}
				"arguments-v2" => {
					row["current_native_core_build_arguments"][1] =
						json!("module-and-cold-source-domains-v2")
				}
				"complete-v2" => {
					row["native_core_source_count_contracts"]
						.as_array_mut()
						.unwrap()
						.truncate(2);
					row["current_native_core_build_source_count_contract"] =
						json!("module-and-cold-source-domains-v2");
					row["current_native_core_build_arguments"][1] =
						json!("module-and-cold-source-domains-v2");
				}
				"duplicate-v3" => {
					let value = row["native_core_source_count_contracts"][2].clone();
					row["native_core_source_count_contracts"]
						.as_array_mut()
						.unwrap()
						.push(value);
				}
				_ => row["native_core_source_count_contracts"]
					.as_array_mut()
					.unwrap()
					.swap(1, 2),
			}
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{mutation}"
		);
	}
}

#[test]
fn duplicated_v3_members_are_refused_even_after_the_pair_is_rebound() {
	let registry: Value = serde_json::from_slice(REGISTRY).unwrap();
	let index = SelfhostModuleProfile::ALL
		.iter()
		.position(|profile| {
			*profile == SelfhostModuleProfile::ClassicV9NativeCoreObjectDevelopmentV1
		})
		.unwrap();
	let row = serde_json::to_string(&registry["module_build_profiles"]["profiles"][index]).unwrap();
	for member in [
		"\"complete_capture_maximum_files\":4096",
		"\"generated_contract_included_in_complete_capture_count\":true",
	] {
		assert_eq!(row.matches(member).count(), 1);
		let changed_row = row.replacen(member, &format!("{member},{member}"), 1);
		let (raw, pair) = changed_module_profiles_raw(|table| {
			assert_eq!(table.matches(&row).count(), 1);
			table.replacen(&row, &changed_row, 1)
		});
		assert!(validate_projection(&raw, &pair, RELEASE_PAIR).is_err());
	}
}

#[test]
fn ordinary_build_declarations_preserve_both_closed_branches() {
	let current = validate_projection(REGISTRY, SOURCE_PAIR, RELEASE_PAIR).unwrap();
	let (legacy, pair) = changed_registry(|registry| {
		let table = registry["module_build_profiles"].as_object_mut().unwrap();
		table.insert("ordinary_build_core_profiles".to_owned(), json!(false));
		for field in [
			"ordinary_build_backend",
			"ordinary_build_profile_option",
			"ordinary_cli_profile_option",
			"ordinary_cli_owner",
			"native_cli_supported",
		] {
			assert!(table.remove(field).is_some(), "{field}");
		}
	});
	assert_eq!(
		validate_projection(&legacy, &pair, RELEASE_PAIR).unwrap(),
		current
	);
}

#[test]
fn ordinary_build_current_declaration_requires_exact_members_and_types() {
	for field in [
		"ordinary_build_core_profiles",
		"ordinary_build_backend",
		"ordinary_build_profile_option",
		"ordinary_cli_profile_option",
		"ordinary_cli_owner",
		"native_cli_supported",
	] {
		for mutation in [
			"missing",
			"null",
			"wrong-string",
			"wrong-bool",
			"integer",
			"array",
		] {
			let (raw, pair) = changed_registry(|registry| {
				let table = registry["module_build_profiles"].as_object_mut().unwrap();
				if mutation == "missing" {
					assert!(table.remove(field).is_some());
				} else {
					let value = match mutation {
						"null" => Value::Null,
						"wrong-string" => json!("unreviewed"),
						"wrong-bool" => json!(field != "ordinary_build_core_profiles"),
						"integer" => json!(0),
						_ => json!([]),
					};
					table.insert(field.to_owned(), value);
				}
			});
			assert!(
				validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
				"{field}:{mutation}"
			);
		}
	}
	let (raw, pair) = changed_registry(|registry| {
		registry["module_build_profiles"]["unreviewed_ordinary_build_authority"] = json!(false);
	});
	assert!(validate_projection(&raw, &pair, RELEASE_PAIR).is_err());
}

#[test]
fn ordinary_build_legacy_declaration_refuses_partial_current_fields() {
	let original: Value = serde_json::from_slice(REGISTRY).unwrap();
	let fields = [
		"ordinary_build_backend",
		"ordinary_build_profile_option",
		"ordinary_cli_profile_option",
		"ordinary_cli_owner",
		"native_cli_supported",
	];
	for added in fields {
		let (raw, pair) = changed_registry(|registry| {
			let table = registry["module_build_profiles"].as_object_mut().unwrap();
			table.insert("ordinary_build_core_profiles".to_owned(), json!(false));
			for field in fields {
				assert!(table.remove(field).is_some());
			}
			table.insert(
				added.to_owned(),
				original["module_build_profiles"][added].clone(),
			);
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{added}"
		);
	}
}

#[test]
fn duplicated_ordinary_build_members_are_refused_after_rebinding() {
	let registry: Value = serde_json::from_slice(REGISTRY).unwrap();
	for field in [
		"ordinary_build_core_profiles",
		"ordinary_build_backend",
		"ordinary_build_profile_option",
		"ordinary_cli_profile_option",
		"ordinary_cli_owner",
		"native_cli_supported",
	] {
		let member = format!(
			"{}:{}",
			serde_json::to_string(field).unwrap(),
			serde_json::to_string(&registry["module_build_profiles"][field]).unwrap()
		);
		let (raw, pair) = changed_module_profiles_raw(|table| {
			assert_eq!(table.matches(&member).count(), 1);
			table.replacen(&member, &format!("{member},{member}"), 1)
		});
		assert!(
			validate_projection(&raw, &pair, RELEASE_PAIR).is_err(),
			"{field}"
		);
	}
}
