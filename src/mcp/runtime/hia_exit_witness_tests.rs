// Copyright 2026 Muvon Un Limited
// SPDX-License-Identifier: Apache-2.0
//! Closed selection and original owner identity for native witness authoring.
use super::*;
use serde_json::json;

fn selection() -> Selection {
	Selection {
		profile: Profile::WorkerPrepareV1,
		executable: "/srv/immutable/hia-worker-prepare".into(),
		sha256: "a".repeat(64),
	}
}

#[test]
fn witness_selection_refuses_unknown_profile_fields_and_incomplete_pins() {
	let original = serde_json::to_value(selection()).unwrap();
	assert_eq!(original["profile"], "worker-prepare-exit-witness-v1");
	for value in [
		"other",
		"selfhost-scalar-leaf-v1",
		"worker-prepare-exit-witness-v2",
	] {
		let mut changed = original.clone();
		changed["profile"] = json!(value);
		assert!(serde_json::from_value::<Selection>(changed).is_err());
	}
	let mut changed = original.clone();
	changed["timeout_seconds"] = json!(600);
	assert!(serde_json::from_value::<Selection>(changed).is_err());
	for pin in ["", "abc", &"0".repeat(64), &"A".repeat(64)] {
		let mut value = selection();
		value.sha256 = pin.into();
		assert!(value.validate().is_err());
	}
}

#[test]
fn witness_image_cannot_select_relative_rebound_or_journal_paths() {
	selection().validate().unwrap();
	for path in [
		"/",
		"relative",
		"/srv/../image",
		"/srv//image",
		"/srv/image/",
	] {
		let mut value = selection();
		value.executable = path.into();
		assert!(value.validate().is_err(), "{path}");
	}
	assert!(selection().outside_journal("/srv/immutable").is_err());
	selection().outside_journal("/srv/journal").unwrap();
}

#[test]
fn absent_witness_selection_preserves_complete_original_owner_bytes() {
	let owner = super::super::hia_release_ledger::tests::owner();
	owner.validate().unwrap();
	assert!(owner.prepared.profile.exit_witness_encoder.is_none());
	let value = serde_json::to_value(&owner).unwrap();
	assert!(value["prepared"]["profile"]
		.get("exit_witness_encoder")
		.is_none());
	let raw = crate::mcp::hia_provider::canonical(&value).unwrap();
	let restored: super::super::hia_release_owner::FrozenOwner =
		serde_json::from_slice(&raw).unwrap();
	restored.validate().unwrap();
	assert_eq!(
		raw,
		crate::mcp::hia_provider::canonical(&serde_json::to_value(restored).unwrap()).unwrap()
	);
}

#[test]
fn an_existing_frozen_owner_cannot_acquire_a_new_witness_author() {
	let mut owner = super::super::hia_release_ledger::tests::owner();
	let original_capture = owner.capture.profile_json.clone();
	owner.prepared.profile.exit_witness_encoder = Some(selection());
	assert_eq!(owner.capture.profile_json, original_capture);
	assert!(owner.validate().is_err());
	let serialized = serde_json::to_value(&owner.prepared.profile).unwrap();
	assert_eq!(
		serialized["exit_witness_encoder"],
		serde_json::to_value(selection()).unwrap()
	);
}

#[test]
fn witness_profile_requires_the_original_release_ledger_and_operator_read_policy() {
	let (mut config, subject, _) = crate::mcp::hia_worker_release::tests::fixture();
	config.hia_worker.as_mut().unwrap().exit_witness_encoder = Some(selection());
	crate::mcp::hia_provider::validate_profile(&config).unwrap();
	let worker = config.hia_worker.as_ref().unwrap();
	assert_eq!(
		subject
			.selected_profile(worker)
			.unwrap()
			.exit_witness_encoder,
		worker.exit_witness_encoder
	);
	for field in [
		"worker_release_manifest",
		"worker_release_sha256",
		"worker_release_ledger_config",
		"worker_release_ledger_sha256",
	] {
		let mut raw = serde_json::to_value(worker).unwrap();
		raw[field] = serde_json::Value::Null;
		let changed: HiaWorkerProfile = serde_json::from_value(raw).unwrap();
		assert!(validate_profile(&config, &changed).is_err(), "{field}");
	}
	for path in [
		"/outside/hia-worker-prepare",
		"/srv/hia-state/hia-worker-prepare",
	] {
		let mut changed = worker.clone();
		changed.exit_witness_encoder.as_mut().unwrap().executable = path.into();
		assert!(validate_profile(&config, &changed).is_err(), "{path}");
	}
	let mut isolated = config.clone();
	isolated.hosts.get_mut("worker").unwrap().execution_mode = ExecutionMode::Isolated;
	assert!(validate_profile(&isolated, worker).is_err());
	let mut protected = config.clone();
	protected
		.hosts
		.get_mut("worker")
		.unwrap()
		.protected_path_prefixes
		.push("/srv/immutable".into());
	assert!(validate_profile(&protected, worker).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn witness_adapter_executes_admission_and_actual_child_ownership_controls() {
	let output = std::process::Command::new("python3")
		.args([
			"-I",
			"-B",
			concat!(
				env!("CARGO_MANIFEST_DIR"),
				"/src/mcp/runtime/hia_exit_witness_tests.py"
			),
		])
		.output()
		.unwrap();
	assert!(
		output.status.success(),
		"stdout: {}\nstderr: {}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
	assert_eq!(result["passed"], true);
	assert_eq!(result["tests"], 15);
	assert_eq!(result["skipped"], 0);
	assert_eq!(result["hia_native_calls"], 0);
	assert_eq!(result["python_process_fixtures"], 7);
}
