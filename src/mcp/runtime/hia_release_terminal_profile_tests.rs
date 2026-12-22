// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use serde_json::json;

#[test]
fn owned_parent_profile_freezes_transport_without_replacing_old_source_bundles() {
	let legacy = fixture();
	assert_eq!(source_bundle_for(&legacy), source_bundle());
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
	let bundle = source_bundle_for(&selected);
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
	assert_eq!(source_bundle_for(&selected).as_object().unwrap().len(), 7);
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
	assert_eq!(source_bundle_for(&selected).as_object().unwrap().len(), 7);
	assert!(validate_manager_observation_transport(owner.manager_scope, true).is_err());
}

fn replace_manifest(capture: &mut Capture, change: impl FnOnce(&mut serde_json::Value)) {
	let mut value: serde_json::Value = serde_json::from_str(&capture.manifest_json).unwrap();
	change(&mut value);
	capture.manifest_json = String::from_utf8(canonical_lf(&value).unwrap()).unwrap();
	capture.selection.manifest_sha256 = sha256(capture.manifest_json.as_bytes());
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
