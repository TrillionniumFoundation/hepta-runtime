// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Finite compiled selection controls. No service, native image or lease runs.
use super::*;
use serde_json::json;

#[test]
fn legacy_success_projects_complete_helpers_and_preserves_v1_sources() {
	let before = original_bundle();
	let selected = source_bundle().unwrap();
	assert_eq!(selected.as_object().unwrap().len(), 7);
	for name in ["protocol", "capture", "terminal", "directory"] {
		assert_eq!(selected[name], before[name], "{name}");
	}
	assert_eq!(
		selected["capture"],
		include_str!("hia_release_ledger_transport.py")
	);
	assert_eq!(
		selected["terminal"],
		include_str!("hia_release_terminal.py")
	);
	let declaration = declaration(DECLARATION).unwrap();
	for (name, projection) in [
		("manager", &declaration.sources.manager),
		("native", &declaration.sources.native),
		("custody", &declaration.sources.custody),
	] {
		let original = before[name].as_str().unwrap();
		let output = selected[name].as_str().unwrap();
		assert_eq!(project(original, projection).unwrap(), output);
		assert_eq!(output.len(), projection.output_bytes);
		assert_eq!(sha256(output.as_bytes()), projection.output_sha256);
		assert_ne!(output, original);
	}
	assert_eq!(selected["manager"], manager_source().unwrap());
	assert_eq!(original_bundle(), before);
	assert_ne!(
		selected,
		super::super::hia_native_read_installed_success::source_bundle().unwrap()
	);
}

#[test]
fn legacy_success_start_retains_the_entire_original_except_two_success_guards() {
	let original = super::super::jobs::original_start_for_native_read_tests();
	let selected = start_code(original).unwrap();
	assert_eq!(sha256(selected.as_bytes()), START_SHA256);
	let declaration = declaration(DECLARATION).unwrap();
	assert_eq!(declaration.start.patches.len(), 2);
	let mut restored = selected.clone();
	for patch in declaration.start.patches.iter().rev() {
		assert_eq!(restored.matches(patch.after.as_str()).count(), 1);
		restored = restored.replacen(&patch.after, &patch.before, 1);
	}
	assert_eq!(restored, original);
	assert!(start_code(&selected).is_err());
	assert!(start_code(&(original.to_owned() + "\n")).is_err());
	let native = super::super::hia_native_read_sources::start_code(original).unwrap();
	assert!(start_code(&native).is_err());
}

#[test]
fn legacy_success_closed_declaration_refuses_crossed_domains_and_extra_authority() {
	for (pointer, value) in [
		("/profile", json!(INSTALLATION_PROFILE)),
		(
			"/schema",
			json!("hepta.hia.native-read-installed-success-source-projection.v1"),
		),
		(
			"/manager_scope",
			json!("system-manager-installed-gateway-success-v1"),
		),
		("/installation_profile", json!(PROFILE)),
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
		"/sources/custody",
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
fn legacy_success_requires_complete_inputs_outputs_and_unique_inverse() {
	let original = include_str!("hia_native_read_success_custody.py");
	for (pointer, value) in [
		("/source_bytes", json!(0)),
		("/source_sha256", json!("0".repeat(64))),
		("/output_bytes", json!(0)),
		("/output_sha256", json!("0".repeat(64))),
		("/patches", json!([])),
		("/patches/0/before", json!("def ")),
		("/patches/0/after", json!("")),
	] {
		let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
		*changed["sources"]["custody"].pointer_mut(pointer).unwrap() = value;
		let declared = declaration(&serde_json::to_string(&changed).unwrap()).unwrap();
		assert!(
			project(original, &declared.sources.custody).is_err(),
			"{pointer}"
		);
	}
	let declared = declaration(DECLARATION).unwrap();
	assert!(project(&(original.to_owned() + "\n"), &declared.sources.custody).is_err());
}

#[cfg(unix)]
#[test]
fn legacy_success_actual_compiled_sources_pass_finite_lifecycle_controls() {
	use std::io::Write;
	use std::process::{Command, Stdio};
	let original_start = super::super::jobs::original_start_for_native_read_tests();
	let input = json!({
		"bundle": {"original": original_bundle(), "selected": source_bundle().unwrap(),
			"declaration": serde_json::from_str::<serde_json::Value>(DECLARATION).unwrap(),
			"jobs": include_str!("jobs.rs")},
		"native_original": super::super::hia_native_read_success_contract::source_bundle(),
		"declaration_raw": DECLARATION,
		"original_start": original_start,
		"selected_start": start_code(original_start).unwrap(),
		"test_support": include_str!("hia_native_read_installed_success_tests.py"),
	});
	let mut child = Command::new("python3")
		.args([
			"-I",
			"-S",
			"-B",
			"-c",
			include_str!("hia_worker_installed_success_tests.py"),
			"--captured-bundle",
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
	assert!(stderr.contains("Ran 26 tests"), "{stderr}");
	assert!(!stderr.contains("skipped"), "{stderr}");
}
