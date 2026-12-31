// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Closed source and protocol controls; physical Worker tests are separate.
use super::*;
use serde_json::json;

#[test]
fn installed_terminal_preserves_original_legacy_ledger_and_complete_inverse() {
	let before = original_bundle();
	let selected = source_bundle().unwrap();
	assert_eq!(selected.as_object().unwrap().len(), 7);
	for name in ["capture", "terminal", "directory"] {
		assert_eq!(selected[name], before[name], "{name}");
	}
	let declared = declaration(DECLARATION).unwrap();
	for (name, projection) in [
		("protocol", &declared.sources.protocol),
		("manager", &declared.sources.manager),
		("native", &declared.sources.native),
		("custody", &declared.sources.custody),
	] {
		let original = before[name].as_str().unwrap();
		let output = selected[name].as_str().unwrap();
		assert_eq!(project(original, projection).unwrap(), output);
		assert_eq!(output.len(), projection.output_bytes);
		assert_eq!(sha256(output.as_bytes()), projection.output_sha256);
		assert_ne!(original, output);
	}
	assert_eq!(selected["manager"], manager_source().unwrap());
	assert_eq!(before, original_bundle());
	assert_ne!(
		selected,
		super::super::hia_worker_installed_success::source_bundle().unwrap()
	);
}

#[test]
fn installed_terminal_start_uses_the_original_child_for_every_terminal_outcome() {
	let original = super::super::jobs::original_start_for_native_read_tests();
	let selected = start_code(original).unwrap();
	let declared = declaration(DECLARATION).unwrap();
	assert_eq!(declared.start.patches.len(), 2);
	assert_eq!(sha256(selected.as_bytes()), START_SHA256);
	assert_eq!(selected.len() + 24, original.len());
	let mut restored = selected.clone();
	for patch in declared.start.patches.iter().rev() {
		assert_eq!(patch.count, 1);
		assert!(patch.before.ends_with(" and rc != 0:"));
		assert_eq!(patch.after, patch.before.replace(" and rc != 0:", ":"));
		restored = restored.replacen(&patch.after, &patch.before, 1);
	}
	assert_eq!(restored, original);
	for crossed in [
		selected,
		original.to_owned() + "\n",
		super::super::hia_worker_installed_success::start_code(original).unwrap(),
		super::super::hia_native_read_sources::start_code(original).unwrap(),
	] {
		assert!(start_code(&crossed).is_err());
	}
}

#[test]
fn installed_terminal_declaration_refuses_crossed_policies_and_extra_authority() {
	for (pointer, value) in [
		("/profile", json!(INSTALLATION_PROFILE)),
		(
			"/schema",
			json!("hepta.hia.legacy-installed-success-source-projection.v1"),
		),
		(
			"/manager_scope",
			json!("system-manager-installed-gateway-legacy-success-v1"),
		),
		("/installation_profile", json!(PROFILE)),
		("/policy_source_sha256", json!("0".repeat(64))),
		("/policy_image_sha256", json!("0".repeat(64))),
		("/start/output_sha256", json!("0".repeat(64))),
	] {
		let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
		*changed.pointer_mut(pointer).unwrap() = value;
		assert!(
			declaration(&serde_json::to_string(&changed).unwrap()).is_err(),
			"{pointer}"
		);
	}
	for pointer in [
		"",
		"/start",
		"/sources",
		"/sources/protocol",
		"/start/patches/0",
	] {
		let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
		changed
			.pointer_mut(pointer)
			.unwrap()
			.as_object_mut()
			.unwrap()
			.insert("extra_authority".into(), json!(true));
		assert!(
			declaration(&serde_json::to_string(&changed).unwrap()).is_err(),
			"{pointer}"
		);
	}
	let duplicate = DECLARATION.replacen("\"profile\":", "\"profile\":\"crossed\",\"profile\":", 1);
	assert!(declaration(&duplicate).is_err());
}

#[test]
fn installed_terminal_projection_refuses_partial_sources_and_recounted_anchors() {
	let original = original_bundle()["custody"].as_str().unwrap().to_owned();
	for (pointer, value) in [
		("/source_bytes", json!(0)),
		("/source_sha256", json!("0".repeat(64))),
		("/output_bytes", json!(0)),
		("/output_sha256", json!("0".repeat(64))),
		("/patches", json!([])),
		("/patches/0/before", json!("def ")),
		("/patches/0/after", json!("")),
		("/patches/0/count", json!(0)),
		("/patches/0/count", json!(2)),
		("/patches/0/count", json!(5)),
	] {
		let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
		*changed["sources"]["custody"].pointer_mut(pointer).unwrap() = value;
		let declared = declaration(&serde_json::to_string(&changed).unwrap()).unwrap();
		assert!(
			project(&original, &declared.sources.custody).is_err(),
			"{pointer}"
		);
	}
	let declared = declaration(DECLARATION).unwrap();
	assert!(project(&(original + "\n"), &declared.sources.custody).is_err());
}

#[cfg(unix)]
#[test]
fn installed_terminal_compiled_transport_refuses_crossed_outcomes_and_domains() {
	use std::io::Write;
	use std::process::{Command, Stdio};
	let original_start = super::super::jobs::original_start_for_native_read_tests();
	let input = json!({
		"original": original_bundle(),
		"selected": source_bundle().unwrap(),
		"declaration": serde_json::from_str::<serde_json::Value>(DECLARATION).unwrap(),
		"original_start": original_start,
		"selected_start": start_code(original_start).unwrap(),
		"policy_source": include_str!("../../../hia/native/worker_terminal_outcome_policy_v1.hepta"),
	});
	let mut child = Command::new("python3")
		.args([
			"-I",
			"-S",
			"-B",
			"-c",
			include_str!("hia_worker_installed_terminal_tests.py"),
		])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child
		.stdin
		.take()
		.unwrap()
		.write_all(&serde_json::to_vec(&input).unwrap())
		.unwrap();
	let output = child.wait_with_output().unwrap();
	let stderr = String::from_utf8(output.stderr).unwrap();
	assert!(
		output.status.success(),
		"{}\n{stderr}",
		String::from_utf8_lossy(&output.stdout)
	);
	assert!(stderr.contains("Ran 7 tests"), "{stderr}");
	assert!(!stderr.contains("skipped"), "{stderr}");
}
