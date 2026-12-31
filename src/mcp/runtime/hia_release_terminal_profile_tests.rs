// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

#[test]
fn owned_parent_profile_freezes_transport_without_replacing_old_source_bundles() {
	let legacy = fixture();
	assert_eq!(source_bundle_for(&legacy).unwrap(), source_bundle());
	let mut selected = fixture();
	let profile = Profile::SameBootSystemManagerOwnedParentV1;
	selected.selection.profile = profile;
	replace_manifest(&mut selected, |value| {
		value["profile"] = serde_json::to_value(profile).unwrap();
		value["compiler_sha256"] = json!(CURRENT_COMPILER_IMAGE_SHA256);
	});
	selected.configuration().unwrap();
	let mut owner = super::super::hia_release_ledger::tests::owner();
	owner.terminal = Some(selected.clone());
	assert!(owner.validate().is_err());
	owner.manager_scope = selected.selection.profile.manager_scope();
	owner.validate().unwrap();
	let frozen = serde_json::to_vec(&owner).unwrap();
	let restored: super::super::hia_release_owner::FrozenOwner =
		serde_json::from_slice(&frozen).unwrap();
	assert_eq!(
		restored.manager_scope,
		Some(ManagerScope::SystemManagerOwnedParentV1)
	);
	assert_eq!(restored.terminal, owner.terminal);
	let bundle = source_bundle_for(&selected).unwrap();
	assert_eq!(bundle.as_object().unwrap().len(), 7);
	for field in ["protocol", "native", "capture", "terminal", "directory"] {
		assert_eq!(bundle[field], source_bundle()[field]);
	}
	assert_eq!(
		bundle["manager"],
		include_str!("hia_worker_system_manager.py")
	);
	assert_eq!(
		bundle["custody"],
		format!(
			"{}\n{}",
			include_str!("hia_worker_terminal_custody.py"),
			include_str!("hia_worker_system_manager_custody.py")
		)
	);
	owner.terminal = Some(legacy);
	assert!(owner.validate().is_err());
	owner.manager_scope = None;
	owner.validate().unwrap();
}

fn fixture() -> Capture {
	let row = |name: &str, sha: &str| PinnedFile {
		path: format!("/srv/terminal/{name}"),
		sha256: sha.into(),
	};
	let manifest = Manifest {
		schema: MANIFEST_SCHEMA.into(),
		profile: Profile::SameBootDevelopmentV1,
		compiler_sha256: COMPILER_IMAGE_SHA256.into(),
		policy_source: row("source.hepta", POLICY_SOURCE_SHA256),
		policy_image: row("policy.image.bin", POLICY_IMAGE_SHA256),
		compiler_input: row("policy.input.bin", POLICY_SOURCE_SHA256),
		compiler_output: row("policy.output.bin", &"a".repeat(64)),
		compiler_receipt: row("policy.receipt.json", &"b".repeat(64)),
		manager_installation: None,
		cold_qualified: false,
		whole_stack_closure: false,
	};
	let manifest_json =
		String::from_utf8(canonical_lf(&serde_json::to_value(manifest).unwrap()).unwrap()).unwrap();
	Capture {
		selection: OperatorProfile {
			profile: Profile::SameBootDevelopmentV1,
			manifest: "/srv/terminal/manifest.json".into(),
			manifest_sha256: sha256(manifest_json.as_bytes()),
		},
		manifest_json,
	}
}

#[test]
fn existing_sudo_profile_requires_its_exact_original_frozen_scope() {
	let mut selected = fixture();
	let profile = Profile::SameBootSystemManagerOwnedParentSudoNV1;
	selected.selection.profile = profile;
	replace_manifest(&mut selected, |value| {
		value["profile"] = serde_json::to_value(profile).unwrap();
		value["compiler_sha256"] = json!(CURRENT_COMPILER_IMAGE_SHA256);
	});
	selected.configuration().unwrap();
	let mut owner = super::super::hia_release_ledger::tests::owner();
	owner.terminal = Some(selected.clone());
	owner.manager_scope = Some(ManagerScope::SystemManagerOwnedParentV1);
	assert!(owner.validate().is_err());
	owner.manager_scope = selected.selection.profile.manager_scope();
	owner.validate().unwrap();
	let raw = serde_json::to_vec(&owner).unwrap();
	let restored: super::super::hia_release_owner::FrozenOwner =
		serde_json::from_slice(&raw).unwrap();
	assert_eq!(
		restored.manager_scope,
		Some(ManagerScope::SystemManagerOwnedParentSudoNV1)
	);
	assert_eq!(restored.terminal, owner.terminal);
	assert_eq!(
		source_bundle_for(&selected)
			.unwrap()
			.as_object()
			.unwrap()
			.len(),
		7
	);
	assert_eq!(source_bundle().as_object().unwrap().len(), 6);
}

#[test]
fn installed_gateway_requires_its_own_frozen_profile_and_complete_installation_pin() {
	let mut selected = fixture();
	let profile = Profile::SameBootSystemManagerInstalledGatewayV1;
	selected.selection.profile = profile;
	replace_manifest(&mut selected, |value| {
		value["profile"] = serde_json::to_value(profile).unwrap();
		value["compiler_sha256"] = json!(CURRENT_COMPILER_IMAGE_SHA256);
	});
	assert!(selected.configuration().is_err());
	replace_manifest(&mut selected, |value| {
		value["manager_installation"] = json!({
			"path": format!("/usr/local/libexec/hepta-worker-manager/u1001/{}/INSTALLATION.json", "f".repeat(64)),
			"sha256": "e".repeat(64)
		});
	});
	selected.configuration().unwrap();
	for changed in [
		json!(null),
		json!({"path": "/srv/terminal/source.hepta", "sha256": "e".repeat(64)}),
		json!({"path": "/srv/terminal/manifest.json", "sha256": "e".repeat(64)}),
		json!({"path": "relative", "sha256": "e".repeat(64)}),
		json!({"path": "/srv/installation", "sha256": "0".repeat(64)}),
	] {
		let mut altered = selected.clone();
		replace_manifest(&mut altered, |value| {
			value["manager_installation"] = changed
		});
		assert!(altered.configuration().is_err());
	}
	let mut old = fixture();
	let installation = selected
		.configuration()
		.unwrap()
		.manager_installation
		.unwrap();
	replace_manifest(&mut old, |value| {
		value["manager_installation"] = serde_json::to_value(installation).unwrap();
	});
	assert!(old.configuration().is_err());
	let mut owner = super::super::hia_release_ledger::tests::owner();
	owner.terminal = Some(selected.clone());
	owner.manager_scope = Some(ManagerScope::SystemManagerOwnedParentSudoNV1);
	assert!(owner.validate().is_err());
	owner.manager_scope = Some(ManagerScope::SystemManagerInstalledGatewayV1);
	owner.validate().unwrap();
	let frozen = serde_json::to_vec(&owner).unwrap();
	let restored: super::super::hia_release_owner::FrozenOwner =
		serde_json::from_slice(&frozen).unwrap();
	assert_eq!(restored.terminal, owner.terminal);
	assert_eq!(restored.manager_scope, owner.manager_scope);
	assert_eq!(
		source_bundle_for(&selected)
			.unwrap()
			.as_object()
			.unwrap()
			.len(),
		7
	);
	assert!(validate_manager_observation_transport(owner.manager_scope, true).is_err());
}

fn replace_manifest(capture: &mut Capture, change: impl FnOnce(&mut serde_json::Value)) {
	let mut value: serde_json::Value = serde_json::from_str(&capture.manifest_json).unwrap();
	change(&mut value);
	capture.manifest_json = String::from_utf8(canonical_lf(&value).unwrap()).unwrap();
	capture.selection.manifest_sha256 = sha256(capture.manifest_json.as_bytes());
}

fn native_read_success_fixture() -> Capture {
	let mut capture = fixture();
	let profile = Profile::SameBootNativeReadSystemManagerOwnedParentSuccessSudoNV1;
	capture.selection.profile = profile;
	replace_manifest(&mut capture, |value| {
		value["schema"] = json!(success::MANIFEST_SCHEMA);
		value["profile"] = serde_json::to_value(profile).unwrap();
		value["compiler_sha256"] = json!(CURRENT_COMPILER_IMAGE_SHA256);
		value["policy_source"]["sha256"] = json!(success::POLICY_SOURCE_SHA256);
		value["compiler_input"]["sha256"] = json!(success::POLICY_SOURCE_SHA256);
		value["policy_image"]["sha256"] = json!(success::POLICY_IMAGE_SHA256);
	});
	capture
}

#[test]
fn success_custody_is_an_explicit_v2_selection_and_cannot_replace_legacy_owners() {
	let selected = native_read_success_fixture();
	selected
		.configuration_for(ReleaseVersion::NativeReadV2)
		.unwrap();
	assert!(selected.configuration().is_err());
	assert_eq!(success::POLICY_SOURCE_SHA256.len(), 64);
	assert_eq!(success::POLICY_IMAGE_SHA256.len(), 64);
	assert_ne!(success::POLICY_SOURCE_SHA256, POLICY_SOURCE_SHA256);
	assert_ne!(success::POLICY_IMAGE_SHA256, POLICY_IMAGE_SHA256);
	let mut legacy = super::super::hia_release_ledger::tests::owner();
	legacy.terminal = Some(selected.clone());
	legacy.manager_scope = selected.selection.profile.manager_scope();
	assert!(legacy.validate().is_err());
	let (_, mut native) = super::super::hia_native_read_release::tests::fixture();
	native.terminal = Some(selected.clone());
	assert!(native.validate().is_err());
	native.manager_scope = selected.selection.profile.manager_scope();
	native.validate().unwrap();
	let bytes = serde_json::to_vec(&native).unwrap();
	let restored: super::super::hia_native_read_release::NativeReadOwner =
		serde_json::from_slice(&bytes).unwrap();
	restored.validate().unwrap();
	assert_eq!(restored.terminal, native.terminal);
	assert_eq!(restored.manager_scope, native.manager_scope);
}

#[test]
fn success_capture_refuses_crossed_protocol_pins_and_expanded_authority() {
	let selected = native_read_success_fixture();
	for (path, value) in [
		("/schema", json!(MANIFEST_SCHEMA)),
		("/compiler_sha256", json!(COMPILER_IMAGE_SHA256)),
		("/policy_source/sha256", json!(POLICY_SOURCE_SHA256)),
		("/compiler_input/sha256", json!(POLICY_SOURCE_SHA256)),
		("/policy_image/sha256", json!(POLICY_IMAGE_SHA256)),
		("/cold_qualified", json!(true)),
		("/whole_stack_closure", json!(true)),
	] {
		let mut crossed = selected.clone();
		replace_manifest(&mut crossed, |value_map| {
			*value_map.pointer_mut(path).unwrap() = value;
		});
		assert!(
			crossed
				.configuration_for(ReleaseVersion::NativeReadV2)
				.is_err(),
			"{path}"
		);
	}
	let mut extra = selected.clone();
	replace_manifest(&mut extra, |value| {
		value["automatic_recovery"] = json!(true)
	});
	assert!(extra
		.configuration_for(ReleaseVersion::NativeReadV2)
		.is_err());
	let mut installation = selected;
	replace_manifest(&mut installation, |value| {
		value["manager_installation"] =
			json!({"path":"/srv/terminal/installation.json", "sha256":"f".repeat(64)});
	});
	assert!(installation
		.configuration_for(ReleaseVersion::NativeReadV2)
		.is_err());
}

#[test]
fn immutable_profile_selects_only_its_explicit_physical_terminal_outcome() {
	for version in [ReleaseVersion::LegacyV1, ReleaseVersion::NativeReadV2] {
		assert_eq!(
			terminal_route(version, None, false).unwrap(),
			TerminalRoute::Normal
		);
		assert!(terminal_route(version, None, true).is_err());
		for profile in [
			Profile::SameBootDevelopmentV1,
			Profile::SameBootDevelopmentV2,
			Profile::SameBootSystemManagerOwnedParentV1,
			Profile::SameBootSystemManagerOwnedParentSudoNV1,
			Profile::SameBootSystemManagerInstalledGatewayV1,
		] {
			if profile == Profile::SameBootSystemManagerInstalledGatewayV1
				&& version == ReleaseVersion::NativeReadV2
			{
				for failure in [false, true] {
					assert_eq!(
						terminal_route(version, Some(profile), failure)
							.unwrap_err()
							.to_string(),
						"legacy installed gateway custody cannot be selected by a native Read owner"
					);
				}
			} else {
				assert_eq!(
					terminal_route(version, Some(profile), false).unwrap(),
					TerminalRoute::Normal
				);
				assert_eq!(
					terminal_route(version, Some(profile), true).unwrap(),
					TerminalRoute::FailureCustody
				);
			}
			assert!(!profile.accepts_outcome(Some(0)));
			assert!(!profile.accepts_outcome(Some(4)));
			assert!(!profile.accepts_outcome(None));
			for outcome in 1..=3 {
				assert!(profile.accepts_outcome(Some(outcome)));
			}
		}
	}
	let success = Profile::SameBootNativeReadSystemManagerOwnedParentSuccessSudoNV1;
	assert_eq!(
		terminal_route(ReleaseVersion::NativeReadV2, Some(success), false).unwrap(),
		TerminalRoute::NativeReadSuccessCustody
	);
	assert!(terminal_route(ReleaseVersion::NativeReadV2, Some(success), true).is_err());
	for failure in [false, true] {
		assert!(terminal_route(ReleaseVersion::LegacyV1, Some(success), failure).is_err());
	}
	for outcome in [
		None,
		Some(0),
		Some(1),
		Some(2),
		Some(3),
		Some(5),
		Some(u64::MAX),
	] {
		assert!(!success.accepts_outcome(outcome));
	}
	assert!(success.accepts_outcome(Some(4)));
}

#[test]
fn success_source_closure_preserves_existing_failure_bundles() {
	let selected = native_read_success_fixture();
	assert!(source_bundle_for_version(&selected, ReleaseVersion::LegacyV1).is_err());
	let bundle = source_bundle_for_version(&selected, ReleaseVersion::NativeReadV2).unwrap();
	assert_eq!(bundle.as_object().unwrap().len(), 7);
	assert_eq!(bundle, success::source_bundle());
	assert_eq!(
		bundle["capture"],
		super::super::hia_native_read_sources::ledger_transport().unwrap()
	);
	assert_eq!(
		bundle["terminal"],
		super::super::hia_native_read_sources::release_terminal().unwrap()
	);
	let old = fixture();
	assert_eq!(
		source_bundle_for_version(&old, ReleaseVersion::LegacyV1).unwrap(),
		source_bundle()
	);
	let old_v2 = source_bundle_for_version(&old, ReleaseVersion::NativeReadV2).unwrap();
	for field in ["protocol", "native", "directory"] {
		assert_eq!(old_v2[field], source_bundle()[field]);
	}
	assert_ne!(old_v2["protocol"], bundle["protocol"]);
	assert_ne!(old_v2["native"], bundle["native"]);
	assert_ne!(old_v2["custody"], bundle["custody"]);
}

#[test]
fn success_envelope_uses_the_frozen_native_owner_and_independent_schema() {
	let (_, mut owner) = super::super::hia_native_read_release::tests::fixture();
	owner.terminal = Some(native_read_success_fixture());
	owner.manager_scope = Some(ManagerScope::SystemManagerOwnedParentSuccessSudoNV1);
	owner.validate().unwrap();
	let digest = sha256(
		&crate::mcp::hia_provider::canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
	);
	let bindings = super::super::hia_release_terminal::bindings(
		&owner,
		digest,
		"/srv/state/jobs/native-read-owner-control".into(),
		"hepta-runtime-job-native-read-owner-control".into(),
	)
	.unwrap();
	let request = envelope(&owner, &bindings).unwrap();
	assert_eq!(request["schema"], success::REQUEST_SCHEMA);
	assert_eq!(
		request["terminal"],
		serde_json::to_value(owner.terminal.as_ref().unwrap()).unwrap()
	);
	assert_eq!(request["bindings"], serde_json::to_value(bindings).unwrap());
	assert_eq!(
		request["ledger"],
		serde_json::to_value(owner.ledger).unwrap()
	);
}

#[test]
fn success_manager_requires_the_actual_native_launcher_and_closed_observation_kind() {
	let scope = ManagerScope::SystemManagerOwnedParentSuccessSudoNV1;
	let original = super::super::jobs::original_start_for_native_read_tests();
	assert!(manager_launch_code_for(original, scope).is_err());
	let native = super::super::hia_native_read_sources::start_code(original).unwrap();
	assert_eq!(sha256(native.as_bytes()), success::START_SHA256);
	assert!(manager_launch_code_for(&(native.clone() + "\n"), scope).is_err());
	let launch = manager_launch_code_for(&native, scope).unwrap();
	assert!(launch.len() < 64 * 1024);
	for kind in ["status", "read", "cancel"] {
		assert!(
			manager_observation_code_for("pass", kind, scope)
				.unwrap()
				.len() < 64 * 1024
		);
	}
	assert!(manager_observation_code_for("pass", "restart", scope).is_err());
	for old in [
		ManagerScope::SystemManagerOwnedParentV1,
		ManagerScope::SystemManagerOwnedParentSudoNV1,
		ManagerScope::SystemManagerInstalledGatewayV1,
	] {
		assert_eq!(
			manager_launch_code_for("original", old).unwrap(),
			manager_launch_code("original").unwrap()
		);
		assert_eq!(
			manager_observation_code_for("original", "status", old).unwrap(),
			manager_observation_code("original", "status").unwrap()
		);
	}
	assert!(validate_manager_observation_transport(Some(scope), true).is_err());
	validate_manager_observation_transport(Some(scope), false).unwrap();
}

#[test]
fn fixed_development_manifest_refuses_rehashed_unsupported_admission() {
	fixture().configuration().unwrap();
	for field in ["cold_qualified", "whole_stack_closure"] {
		let mut altered = fixture();
		replace_manifest(&mut altered, |v| v[field] = json!(true));
		assert!(altered.configuration().is_err());
	}
	for field in ["policy_source", "compiler_input", "policy_image"] {
		let mut altered = fixture();
		replace_manifest(&mut altered, |v| v[field]["sha256"] = json!("c".repeat(64)));
		assert!(altered.configuration().is_err());
	}
	for value in ["other", "same-boot-native-terminal-production-v1"] {
		let mut altered = fixture();
		replace_manifest(&mut altered, |v| v["profile"] = json!(value));
		assert!(altered.configuration().is_err());
	}
	let mut changed = fixture();
	replace_manifest(&mut changed, |v| v["extra_authority"] = json!(true));
	assert!(changed.configuration().is_err());
}

#[test]
fn versioned_compiler_identity_preserves_original_owners_and_refuses_crossed_pins() {
	for (profile, compiler, other) in [
		(
			Profile::SameBootDevelopmentV1,
			COMPILER_IMAGE_SHA256,
			CURRENT_COMPILER_IMAGE_SHA256,
		),
		(
			Profile::SameBootDevelopmentV2,
			CURRENT_COMPILER_IMAGE_SHA256,
			COMPILER_IMAGE_SHA256,
		),
		(
			Profile::SameBootSystemManagerOwnedParentV1,
			CURRENT_COMPILER_IMAGE_SHA256,
			COMPILER_IMAGE_SHA256,
		),
	] {
		let mut selected = fixture();
		selected.selection.profile = profile;
		replace_manifest(&mut selected, |value| {
			value["profile"] = serde_json::to_value(profile).unwrap();
			value["compiler_sha256"] = json!(compiler);
		});
		selected.configuration().unwrap();
		for unsupported in [other.to_string(), "c".repeat(64)] {
			let mut crossed = selected.clone();
			replace_manifest(&mut crossed, |value| {
				value["compiler_sha256"] = json!(unsupported);
			});
			assert!(crossed.configuration().is_err());
		}
	}
}

#[test]
fn original_terminal_capture_rejects_overlap_noncanonical_and_changed_bytes() {
	for path in [
		"/srv/terminal/source.hepta",
		"/srv/terminal/manifest.json",
		"/srv/../policy",
		"/",
		"relative",
	] {
		let mut altered = fixture();
		replace_manifest(&mut altered, |v| v["compiler_output"]["path"] = json!(path));
		assert!(altered.configuration().is_err(), "{path}");
	}
	let mut changed = fixture();
	changed.manifest_json.push(' ');
	assert!(changed.configuration().is_err());
	changed.selection.manifest_sha256 = sha256(changed.manifest_json.as_bytes());
	assert!(changed.configuration().is_err());
}

#[test]
fn absent_selection_preserves_original_owner_bytes_and_worker_hashes() {
	let owner = super::super::hia_release_ledger::tests::owner();
	let value = serde_json::to_value(&owner).unwrap();
	assert!(value.get("terminal").is_none());
	assert!(value.get("manager_scope").is_none());
	let bytes = crate::mcp::hia_provider::canonical(&value).unwrap();
	let restored: super::super::hia_release_owner::FrozenOwner =
		serde_json::from_slice(&bytes).unwrap();
	restored.validate().unwrap();
	assert_eq!(
		bytes,
		crate::mcp::hia_provider::canonical(&serde_json::to_value(restored).unwrap()).unwrap()
	);
	let (config, _, _) = crate::mcp::hia_worker_release::tests::fixture();
	assert!(serde_json::to_value(config)
		.unwrap()
		.get("hia_worker_terminal")
		.is_none());
}

#[test]
fn selected_terminal_envelope_binds_frozen_owner_and_finite_first_worker() {
	let mut owner = super::super::hia_release_ledger::tests::owner();
	let before = owner.prepared.profile.clone();
	owner.terminal = Some(fixture());
	owner.validate().unwrap();
	assert_eq!(before, owner.prepared.profile);
	let digest = sha256(
		&crate::mcp::hia_provider::canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
	);
	let binding = super::super::hia_release_terminal::bindings(
		&owner,
		digest.clone(),
		"/srv/state/jobs/original-job".into(),
		"hepta-runtime-job-original-job".into(),
	)
	.unwrap();
	let value = envelope(&owner, &binding).unwrap();
	assert_eq!(value["bindings"]["owner_sha256"], digest);
	assert_eq!(
		value["terminal"],
		serde_json::to_value(owner.terminal.as_ref().unwrap()).unwrap()
	);
	assert_eq!(
		value["ledger"],
		serde_json::to_value(&owner.ledger).unwrap()
	);
	assert_eq!(
		value["custody_seconds"].as_u64().unwrap(),
		owner.prepared.params.timeout_seconds.unwrap() + 60
	);
	for timeout in [None, Some(0), Some(86341), Some(u64::MAX)] {
		owner.prepared.params.timeout_seconds = timeout;
		assert!(envelope(&owner, &binding).is_err());
	}
}

fn installed_native_read_success_fixture() -> Capture {
	let mut capture = native_read_success_fixture();
	let profile = Profile::SameBootNativeReadSystemManagerInstalledGatewaySuccessV1;
	capture.selection.profile = profile;
	replace_manifest(&mut capture, |value| {
		value["profile"] = serde_json::to_value(profile).unwrap();
		value["manager_installation"] = json!({
			"path": format!("/usr/local/libexec/hepta-worker-manager/u1001/{}/INSTALLATION.json", "f".repeat(64)),
			"sha256": "e".repeat(64)
		});
	});
	capture
}

#[test]
fn installed_native_read_success_has_one_explicit_owner_and_original_terminal_outcome() {
	let selected = installed_native_read_success_fixture();
	selected
		.configuration_for(ReleaseVersion::NativeReadV2)
		.unwrap();
	assert!(selected.configuration().is_err());
	assert!(selected.selection.profile.requires_installed_gateway());
	assert_eq!(
		selected.selection.profile.manager_scope(),
		Some(ManagerScope::SystemManagerInstalledGatewaySuccessV1)
	);
	assert_eq!(
		terminal_route(
			ReleaseVersion::NativeReadV2,
			Some(selected.selection.profile),
			false
		)
		.unwrap(),
		TerminalRoute::NativeReadSuccessCustody
	);
	assert!(terminal_route(
		ReleaseVersion::NativeReadV2,
		Some(selected.selection.profile),
		true
	)
	.is_err());
	assert!(terminal_route(
		ReleaseVersion::LegacyV1,
		Some(selected.selection.profile),
		false
	)
	.is_err());
	for outcome in [
		None,
		Some(0),
		Some(1),
		Some(2),
		Some(3),
		Some(5),
		Some(u64::MAX),
	] {
		assert!(!selected.selection.profile.accepts_outcome(outcome));
	}
	assert!(selected.selection.profile.accepts_outcome(Some(4)));
}

#[test]
fn installed_native_read_success_freezes_installation_and_refuses_crossed_profiles() {
	let selected = installed_native_read_success_fixture();
	for replacement in [
		json!(null),
		json!({"path":"relative", "sha256":"e".repeat(64)}),
		json!({"path":"/srv/terminal/manifest.json", "sha256":"e".repeat(64)}),
		json!({"path":"/srv/installation.json", "sha256":"0".repeat(64)}),
	] {
		let mut altered = selected.clone();
		replace_manifest(&mut altered, |value| {
			value["manager_installation"] = replacement
		});
		assert!(altered
			.configuration_for(ReleaseVersion::NativeReadV2)
			.is_err());
	}
	for profile in [
		Profile::SameBootSystemManagerInstalledGatewayV1,
		Profile::SameBootNativeReadSystemManagerOwnedParentSuccessSudoNV1,
	] {
		let mut altered = selected.clone();
		altered.selection.profile = profile;
		assert!(altered
			.configuration_for(ReleaseVersion::NativeReadV2)
			.is_err());
	}
	let (_, mut owner) = super::super::hia_native_read_release::tests::fixture();
	owner.execution_protocol = None;
	owner.terminal = Some(selected.clone());
	owner.manager_scope = selected.selection.profile.manager_scope();
	owner.validate().unwrap();
	let raw = serde_json::to_vec(&owner).unwrap();
	let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
	assert!(value.get("execution_protocol").is_none());
	let restored: super::super::hia_native_read_release::NativeReadOwner =
		serde_json::from_slice(&raw).unwrap();
	restored.validate().unwrap();
	assert_eq!(raw, serde_json::to_vec(&restored).unwrap());
	assert_eq!(restored.terminal, owner.terminal);
	for scope in [
		None,
		Some(ManagerScope::SystemManagerInstalledGatewayV1),
		Some(ManagerScope::SystemManagerOwnedParentSuccessSudoNV1),
	] {
		let mut crossed = owner.clone();
		crossed.manager_scope = scope;
		assert!(crossed.validate().is_err());
	}
	let mut invalid: serde_json::Value = serde_json::from_slice(&raw).unwrap();
	invalid["execution_protocol"] = serde_json::Value::Null;
	assert!(
		serde_json::from_value::<super::super::hia_native_read_release::NativeReadOwner>(invalid)
			.is_err()
	);
}

#[test]
fn installed_native_read_success_uses_its_exact_seven_sources_and_no_connected_protocol() {
	let selected = installed_native_read_success_fixture();
	assert!(source_bundle_for_version(&selected, ReleaseVersion::LegacyV1).is_err());
	let bundle = source_bundle_for_version(&selected, ReleaseVersion::NativeReadV2).unwrap();
	assert_eq!(bundle, installed_success::source_bundle().unwrap());
	assert_eq!(bundle.as_object().unwrap().len(), 7);
	assert_eq!(source_bundle_for(&selected).unwrap(), bundle);
	assert!(
		super::super::hia_native_read_sources::connected::first_admission(Some(&selected))
			.unwrap()
			.is_none()
	);
	assert!(
		super::super::hia_native_read_sources::connected::first_admission(None)
			.unwrap()
			.is_some()
	);
	assert_eq!(
		source_bundle_for_version(&native_read_success_fixture(), ReleaseVersion::NativeReadV2)
			.unwrap(),
		success::source_bundle()
	);
}

#[test]
fn installed_native_read_success_launch_and_observations_refuse_other_domains() {
	let scope = ManagerScope::SystemManagerInstalledGatewaySuccessV1;
	let original = super::super::jobs::original_start_for_native_read_tests();
	let native = super::super::hia_native_read_sources::start_code(original).unwrap();
	assert!(manager_launch_code_for(original, scope).is_err());
	assert!(manager_launch_code_for(&(native.clone() + "\n"), scope).is_err());
	let launch = manager_launch_code_for(&native, scope).unwrap();
	assert!(launch.len() < 64 * 1024);
	assert_ne!(
		launch,
		manager_launch_code_for(
			&native,
			ManagerScope::SystemManagerOwnedParentSuccessSudoNV1
		)
		.unwrap()
	);
	for kind in ["status", "read", "cancel"] {
		let code = manager_observation_code_for("pass", kind, scope).unwrap();
		assert!(code.len() < 64 * 1024);
		assert_ne!(
			code,
			manager_observation_code_for(
				"pass",
				kind,
				ManagerScope::SystemManagerOwnedParentSuccessSudoNV1
			)
			.unwrap()
		);
	}
	assert!(manager_observation_code_for("pass", "restart", scope).is_err());
	assert!(validate_manager_observation_transport(Some(scope), true).is_err());
	validate_manager_observation_transport(Some(scope), false).unwrap();
}

#[test]
fn installed_native_read_success_envelope_preserves_complete_frozen_capture_and_deadlines() {
	let (_, mut owner) = super::super::hia_native_read_release::tests::fixture();
	owner.execution_protocol = None;
	owner.terminal = Some(installed_native_read_success_fixture());
	owner.manager_scope = Some(ManagerScope::SystemManagerInstalledGatewaySuccessV1);
	owner.validate().unwrap();
	let digest = sha256(
		&crate::mcp::hia_provider::canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
	);
	let bindings = super::super::hia_release_terminal::bindings(
		&owner,
		digest,
		"/srv/state/jobs/native-read-owner-control".into(),
		"hepta-runtime-job-native-read-owner-control".into(),
	)
	.unwrap();
	let value = envelope(&owner, &bindings).unwrap();
	assert_eq!(value["schema"], success::REQUEST_SCHEMA);
	assert_eq!(
		value["terminal"],
		serde_json::to_value(owner.terminal.as_ref().unwrap()).unwrap()
	);
	assert_eq!(value["bindings"], serde_json::to_value(bindings).unwrap());
	assert_eq!(
		value["ledger"],
		serde_json::to_value(&owner.ledger).unwrap()
	);
	assert_eq!(value["timeout_seconds"], owner.helper_timeout_seconds());
	assert_eq!(
		value["custody_seconds"],
		owner.prepared.params.timeout_seconds.unwrap() + 60
	);
}

#[test]
fn installed_gateway_versions_refuse_crossed_owners_before_manifest_or_source_use() {
	let generic = Profile::SameBootSystemManagerInstalledGatewayV1;
	let success = Profile::SameBootNativeReadSystemManagerInstalledGatewaySuccessV1;
	generic.validate_version(ReleaseVersion::LegacyV1).unwrap();
	success
		.validate_version(ReleaseVersion::NativeReadV2)
		.unwrap();
	let refused = generic
		.validate_version(ReleaseVersion::NativeReadV2)
		.unwrap_err();
	assert_eq!(
		refused.to_string(),
		"legacy installed gateway custody cannot be selected by a native Read owner"
	);
	assert!(success.validate_version(ReleaseVersion::LegacyV1).is_err());
	assert_eq!(
		terminal_route(ReleaseVersion::LegacyV1, Some(generic), true).unwrap(),
		TerminalRoute::FailureCustody
	);
	assert_eq!(
		terminal_route(ReleaseVersion::LegacyV1, Some(generic), false).unwrap(),
		TerminalRoute::Normal
	);
	for failed in [false, true] {
		assert!(terminal_route(ReleaseVersion::NativeReadV2, Some(generic), failed).is_err());
		assert!(terminal_route(ReleaseVersion::LegacyV1, Some(success), failed).is_err());
	}
	let mut legacy = fixture();
	legacy.selection.profile = generic;
	replace_manifest(&mut legacy, |value| {
		value["profile"] = serde_json::to_value(generic).unwrap();
		value["compiler_sha256"] = json!(CURRENT_COMPILER_IMAGE_SHA256);
		value["manager_installation"] = json!({
			"path": format!("/usr/local/libexec/hepta-worker-manager/u1001/{}/INSTALLATION.json", "f".repeat(64)),
			"sha256": "e".repeat(64)
		});
	});
	legacy.configuration_for(ReleaseVersion::LegacyV1).unwrap();
	assert_eq!(
		legacy
			.configuration_for(ReleaseVersion::NativeReadV2)
			.unwrap_err()
			.to_string(),
		refused.to_string()
	);
	assert!(source_bundle_for_version(&legacy, ReleaseVersion::NativeReadV2).is_err());
	assert_eq!(
		source_bundle_for_version(&legacy, ReleaseVersion::LegacyV1).unwrap(),
		source_bundle_for(&legacy).unwrap()
	);
	legacy.manifest_json.clear();
	assert_eq!(
		legacy
			.configuration_for(ReleaseVersion::NativeReadV2)
			.unwrap_err()
			.to_string(),
		refused.to_string()
	);
	let selected = installed_native_read_success_fixture();
	selected
		.configuration_for(ReleaseVersion::NativeReadV2)
		.unwrap();
	assert!(selected
		.configuration_for(ReleaseVersion::LegacyV1)
		.is_err());
}

fn installed_legacy_success_fixture() -> Capture {
	let mut capture = installed_native_read_success_fixture();
	let profile = Profile::SameBootLegacyWorkerSystemManagerInstalledGatewaySuccessV1;
	capture.selection.profile = profile;
	replace_manifest(&mut capture, |value| {
		value["profile"] = serde_json::to_value(profile).unwrap();
	});
	capture
}

#[test]
fn installed_legacy_success_has_one_version_profile_and_physical_outcome() {
	let selected = installed_legacy_success_fixture();
	selected
		.configuration_for(ReleaseVersion::LegacyV1)
		.unwrap();
	assert!(selected
		.configuration_for(ReleaseVersion::NativeReadV2)
		.is_err());
	let profile = selected.selection.profile;
	assert!(profile.requires_installed_gateway());
	assert!(!profile.is_native_read_success());
	assert_eq!(
		profile.manager_scope(),
		Some(ManagerScope::SystemManagerInstalledGatewayLegacySuccessV1)
	);
	assert_eq!(
		terminal_route(ReleaseVersion::LegacyV1, Some(profile), false).unwrap(),
		TerminalRoute::LegacyWorkerSuccessCustody
	);
	assert!(terminal_route(ReleaseVersion::LegacyV1, Some(profile), true).is_err());
	for failed in [false, true] {
		assert!(terminal_route(ReleaseVersion::NativeReadV2, Some(profile), failed).is_err());
	}
	assert!(profile.accepts_outcome(Some(4)));
	for outcome in [
		None,
		Some(0),
		Some(1),
		Some(2),
		Some(3),
		Some(5),
		Some(u64::MAX),
	] {
		assert!(!profile.accepts_outcome(outcome));
	}
	let old = Profile::SameBootSystemManagerInstalledGatewayV1;
	assert_eq!(
		terminal_route(ReleaseVersion::LegacyV1, Some(old), false).unwrap(),
		TerminalRoute::Normal
	);
	assert_eq!(
		terminal_route(ReleaseVersion::LegacyV1, Some(old), true).unwrap(),
		TerminalRoute::FailureCustody
	);
	for outcome in 1..=3 {
		assert!(old.accepts_outcome(Some(outcome)));
	}
	assert!(!old.accepts_outcome(Some(4)));
}

#[test]
fn installed_legacy_success_freezes_owner_and_rejects_old_or_native_manager_scopes() {
	let selected = installed_legacy_success_fixture();
	let mut owner = super::super::hia_release_ledger::tests::owner();
	owner.terminal = Some(selected.clone());
	owner.manager_scope = selected.selection.profile.manager_scope();
	owner.validate().unwrap();
	let raw = serde_json::to_vec(&owner).unwrap();
	let restored: super::super::hia_release_owner::FrozenOwner =
		serde_json::from_slice(&raw).unwrap();
	restored.validate().unwrap();
	assert_eq!(serde_json::to_vec(&restored).unwrap(), raw);
	for scope in [
		None,
		Some(ManagerScope::SystemManagerInstalledGatewayV1),
		Some(ManagerScope::SystemManagerInstalledGatewaySuccessV1),
		Some(ManagerScope::SystemManagerOwnedParentSuccessSudoNV1),
	] {
		let mut crossed = owner.clone();
		crossed.manager_scope = scope;
		assert!(crossed.validate().is_err());
	}
	let (_, mut native) = super::super::hia_native_read_release::tests::fixture();
	native.execution_protocol = None;
	native.terminal = Some(selected);
	native.manager_scope = owner.manager_scope;
	assert!(native.validate().is_err());
	owner.terminal = Some(installed_native_read_success_fixture());
	assert!(owner.validate().is_err());
}

#[test]
fn installed_legacy_success_requires_all_manifest_pins_and_immutable_installation() {
	let selected = installed_legacy_success_fixture();
	for (path, value) in [
		("/schema", json!(MANIFEST_SCHEMA)),
		("/policy_source/sha256", json!(POLICY_SOURCE_SHA256)),
		("/policy_image/sha256", json!(POLICY_IMAGE_SHA256)),
		("/compiler_input/sha256", json!(POLICY_SOURCE_SHA256)),
		("/compiler_sha256", json!(COMPILER_IMAGE_SHA256)),
		("/manager_installation", json!(null)),
		(
			"/manager_installation/path",
			json!("/srv/terminal/manifest.json"),
		),
		("/manager_installation/sha256", json!("0".repeat(64))),
		("/cold_qualified", json!(true)),
		("/whole_stack_closure", json!(true)),
	] {
		let mut changed = selected.clone();
		replace_manifest(&mut changed, |manifest| {
			*manifest.pointer_mut(path).unwrap() = value
		});
		assert!(changed.configuration().is_err(), "{path}");
	}
	for profile in [
		Profile::SameBootSystemManagerInstalledGatewayV1,
		Profile::SameBootNativeReadSystemManagerInstalledGatewaySuccessV1,
	] {
		let mut crossed = selected.clone();
		crossed.selection.profile = profile;
		assert!(crossed.configuration().is_err());
	}
}

#[test]
fn installed_legacy_success_keeps_seven_sources_and_original_failure_closures() {
	let selected = installed_legacy_success_fixture();
	let bundle = source_bundle_for_version(&selected, ReleaseVersion::LegacyV1).unwrap();
	assert_eq!(bundle, legacy_success::source_bundle().unwrap());
	assert_eq!(bundle.as_object().unwrap().len(), 7);
	assert_eq!(bundle["capture"], source_bundle()["capture"]);
	assert_eq!(bundle["terminal"], source_bundle()["terminal"]);
	assert!(source_bundle_for_version(&selected, ReleaseVersion::NativeReadV2).is_err());
	assert_eq!(source_bundle_for(&fixture()).unwrap(), source_bundle());
	assert_eq!(
		source_bundle_for_version(
			&installed_native_read_success_fixture(),
			ReleaseVersion::NativeReadV2
		)
		.unwrap(),
		installed_success::source_bundle().unwrap()
	);
}

#[test]
fn installed_legacy_success_accepts_only_original_start_before_its_exact_projection() {
	let scope = ManagerScope::SystemManagerInstalledGatewayLegacySuccessV1;
	let original = super::super::jobs::original_start_for_native_read_tests();
	let native = super::super::hia_native_read_sources::start_code(original).unwrap();
	let selected = legacy_success::start_code(original).unwrap();
	assert!(manager_launch_code_for(original, scope).unwrap().len() < 64 * 1024);
	for bad in [&native, &selected, &(original.to_owned() + "\n")] {
		assert!(manager_launch_code_for(bad, scope).is_err());
	}
	assert!(manager_launch_code_for(
		&selected,
		ManagerScope::SystemManagerInstalledGatewaySuccessV1
	)
	.is_err());
	for kind in ["status", "read", "cancel"] {
		assert!(
			manager_observation_code_for("pass", kind, scope)
				.unwrap()
				.len() < 64 * 1024
		);
	}
	assert!(manager_observation_code_for("pass", "restart", scope).is_err());
	assert!(validate_manager_observation_transport(Some(scope), true).is_err());
	validate_manager_observation_transport(Some(scope), false).unwrap();
}

#[test]
fn installed_legacy_success_envelope_retains_original_ledger_and_deadlines() {
	let mut owner = super::super::hia_release_ledger::tests::owner();
	owner.terminal = Some(installed_legacy_success_fixture());
	owner.manager_scope = Some(ManagerScope::SystemManagerInstalledGatewayLegacySuccessV1);
	owner.validate().unwrap();
	let digest = sha256(
		&crate::mcp::hia_provider::canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
	);
	let bindings = super::super::hia_release_terminal::bindings(
		&owner,
		digest,
		"/srv/state/jobs/original-job".into(),
		"hepta-runtime-job-original-job".into(),
	)
	.unwrap();
	let value = envelope(&owner, &bindings).unwrap();
	assert_eq!(value["schema"], success::REQUEST_SCHEMA);
	assert_eq!(value["bindings"], serde_json::to_value(bindings).unwrap());
	assert_eq!(
		value["ledger"],
		serde_json::to_value(&owner.ledger).unwrap()
	);
	assert_eq!(value["timeout_seconds"], owner.helper_timeout_seconds());
	assert_eq!(
		value["custody_seconds"],
		owner.prepared.params.timeout_seconds.unwrap() + 60
	);
}

fn installed_legacy_terminal_fixture() -> Capture {
	let mut capture = installed_legacy_success_fixture();
	let profile = Profile::SameBootLegacyWorkerSystemManagerInstalledGatewayTerminalV1;
	capture.selection.profile = profile;
	replace_manifest(&mut capture, |value| {
		value["schema"] = json!(legacy_terminal::MANIFEST_SCHEMA);
		value["profile"] = serde_json::to_value(profile).unwrap();
		value["policy_source"]["sha256"] = json!(legacy_terminal::POLICY_SOURCE_SHA256);
		value["policy_image"]["sha256"] = json!(legacy_terminal::POLICY_IMAGE_SHA256);
		value["compiler_input"]["sha256"] = json!(legacy_terminal::POLICY_SOURCE_SHA256);
	});
	capture
}

#[test]
fn installed_legacy_terminal_uses_one_selection_for_all_actual_outcomes() {
	let selected = installed_legacy_terminal_fixture();
	selected
		.configuration_for(ReleaseVersion::LegacyV1)
		.unwrap();
	let profile = selected.selection.profile;
	assert!(profile.requires_installed_gateway());
	assert!(!profile.is_native_read_success());
	assert_eq!(
		serde_json::to_value(profile).unwrap(),
		legacy_terminal::PROFILE
	);
	assert_eq!(
		profile.manager_scope().unwrap().as_str(),
		legacy_terminal::MANAGER_SCOPE
	);
	for failure in [false, true] {
		assert_eq!(
			terminal_route(ReleaseVersion::LegacyV1, Some(profile), failure).unwrap(),
			TerminalRoute::LegacyWorkerTerminalCustody
		);
		assert!(terminal_route(ReleaseVersion::NativeReadV2, Some(profile), failure).is_err());
	}
	for outcome in 1..=4 {
		assert!(profile.accepts_outcome(Some(outcome)));
	}
	for outcome in [None, Some(0), Some(5), Some(u64::MAX)] {
		assert!(!profile.accepts_outcome(outcome));
	}
	let failure_only = Profile::SameBootSystemManagerInstalledGatewayV1;
	let success_only = Profile::SameBootLegacyWorkerSystemManagerInstalledGatewaySuccessV1;
	assert!(!failure_only.accepts_outcome(Some(4)));
	assert!(terminal_route(ReleaseVersion::LegacyV1, Some(success_only), true).is_err());
	assert_eq!(
		terminal_route(ReleaseVersion::LegacyV1, Some(failure_only), false).unwrap(),
		TerminalRoute::Normal
	);
}

#[test]
fn installed_legacy_terminal_preserves_the_frozen_owner_and_rejects_other_scopes() {
	let selected = installed_legacy_terminal_fixture();
	let mut owner = super::super::hia_release_ledger::tests::owner();
	owner.terminal = Some(selected.clone());
	owner.manager_scope = selected.selection.profile.manager_scope();
	owner.validate().unwrap();
	let raw = serde_json::to_vec(&owner).unwrap();
	let restored: super::super::hia_release_owner::FrozenOwner =
		serde_json::from_slice(&raw).unwrap();
	restored.validate().unwrap();
	assert_eq!(serde_json::to_vec(&restored).unwrap(), raw);
	for scope in [
		None,
		Some(ManagerScope::SystemManagerInstalledGatewayV1),
		Some(ManagerScope::SystemManagerInstalledGatewayLegacySuccessV1),
		Some(ManagerScope::SystemManagerInstalledGatewaySuccessV1),
		Some(ManagerScope::SystemManagerOwnedParentSuccessSudoNV1),
	] {
		let mut crossed = owner.clone();
		crossed.manager_scope = scope;
		assert!(crossed.validate().is_err());
	}
	let (_, mut native) = super::super::hia_native_read_release::tests::fixture();
	native.execution_protocol = None;
	native.terminal = Some(selected);
	native.manager_scope = owner.manager_scope;
	assert!(native.validate().is_err());
	owner.terminal = Some(installed_legacy_success_fixture());
	assert!(owner.validate().is_err());
}

#[test]
fn installed_legacy_terminal_requires_its_actual_policy_and_original_installation() {
	let selected = installed_legacy_terminal_fixture();
	for (path, value) in [
		("/schema", json!(MANIFEST_SCHEMA)),
		("/schema", json!(success::MANIFEST_SCHEMA)),
		("/policy_source/sha256", json!(POLICY_SOURCE_SHA256)),
		(
			"/policy_source/sha256",
			json!(success::POLICY_SOURCE_SHA256),
		),
		("/policy_image/sha256", json!(POLICY_IMAGE_SHA256)),
		("/policy_image/sha256", json!(success::POLICY_IMAGE_SHA256)),
		("/compiler_input/sha256", json!(POLICY_SOURCE_SHA256)),
		("/compiler_sha256", json!(COMPILER_IMAGE_SHA256)),
		("/manager_installation", json!(null)),
		(
			"/manager_installation/path",
			json!("/srv/terminal/manifest.json"),
		),
		("/manager_installation/sha256", json!("0".repeat(64))),
		("/cold_qualified", json!(true)),
		("/whole_stack_closure", json!(true)),
	] {
		let mut changed = selected.clone();
		replace_manifest(&mut changed, |manifest| {
			*manifest.pointer_mut(path).unwrap() = value
		});
		assert!(changed.configuration().is_err(), "{path}");
	}
	for profile in [
		Profile::SameBootSystemManagerInstalledGatewayV1,
		Profile::SameBootLegacyWorkerSystemManagerInstalledGatewaySuccessV1,
		Profile::SameBootNativeReadSystemManagerInstalledGatewaySuccessV1,
	] {
		let mut crossed = selected.clone();
		crossed.selection.profile = profile;
		assert!(crossed.configuration().is_err());
	}
}

#[test]
fn installed_legacy_terminal_keeps_the_original_ledger_and_separates_wire_domains() {
	let selected = installed_legacy_terminal_fixture();
	let bundle = source_bundle_for_version(&selected, ReleaseVersion::LegacyV1).unwrap();
	assert_eq!(bundle, legacy_terminal::source_bundle().unwrap());
	assert_eq!(bundle.as_object().unwrap().len(), 7);
	for name in ["capture", "terminal", "directory"] {
		assert_eq!(bundle[name], source_bundle()[name]);
	}
	assert_ne!(bundle["protocol"], source_bundle()["protocol"]);
	assert_ne!(
		bundle["protocol"],
		legacy_success::source_bundle().unwrap()["protocol"]
	);
	assert!(source_bundle_for_version(&selected, ReleaseVersion::NativeReadV2).is_err());
	assert_eq!(source_bundle_for(&fixture()).unwrap(), source_bundle());
	assert_eq!(
		source_bundle_for(&installed_legacy_success_fixture()).unwrap(),
		legacy_success::source_bundle().unwrap()
	);
}

#[test]
fn installed_legacy_terminal_launch_requires_the_original_start_and_observation_scope() {
	let scope = ManagerScope::SystemManagerInstalledGatewayLegacyTerminalV1;
	let original = super::super::jobs::original_start_for_native_read_tests();
	assert!(manager_launch_code_for(original, scope).unwrap().len() < 64 * 1024);
	for bad in [
		original.to_owned() + "\n",
		legacy_terminal::start_code(original).unwrap(),
		legacy_success::start_code(original).unwrap(),
		super::super::hia_native_read_sources::start_code(original).unwrap(),
	] {
		assert!(manager_launch_code_for(&bad, scope).is_err());
	}
	for kind in ["status", "read", "cancel"] {
		assert!(
			manager_observation_code_for("pass", kind, scope)
				.unwrap()
				.len() < 64 * 1024
		);
	}
	assert!(manager_observation_code_for("pass", "restart", scope).is_err());
	assert!(validate_manager_observation_transport(Some(scope), true).is_err());
	validate_manager_observation_transport(Some(scope), false).unwrap();
}

#[test]
fn installed_legacy_terminal_envelope_binds_the_actual_owner_and_original_deadlines() {
	let mut owner = super::super::hia_release_ledger::tests::owner();
	owner.terminal = Some(installed_legacy_terminal_fixture());
	owner.manager_scope = Some(ManagerScope::SystemManagerInstalledGatewayLegacyTerminalV1);
	owner.validate().unwrap();
	let digest = sha256(
		&crate::mcp::hia_provider::canonical(&serde_json::to_value(&owner).unwrap()).unwrap(),
	);
	let bindings = super::super::hia_release_terminal::bindings(
		&owner,
		digest,
		"/srv/state/jobs/original-job".into(),
		"hepta-runtime-job-original-job".into(),
	)
	.unwrap();
	let value = envelope(&owner, &bindings).unwrap();
	assert_eq!(value["schema"], legacy_terminal::REQUEST_SCHEMA);
	assert_eq!(value["bindings"], serde_json::to_value(bindings).unwrap());
	assert_eq!(
		value["ledger"],
		serde_json::to_value(&owner.ledger).unwrap()
	);
	assert_eq!(value["timeout_seconds"], owner.helper_timeout_seconds());
	assert_eq!(
		value["custody_seconds"],
		owner.prepared.params.timeout_seconds.unwrap() + 60
	);
}
