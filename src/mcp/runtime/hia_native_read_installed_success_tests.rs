// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Finite source projection controls; no service, native image or lease runs.
use super::*;
use serde_json::json;

#[test]
fn installed_success_projects_only_its_three_complete_members() {
	let before = super::super::hia_native_read_success_contract::source_bundle();
	let after = source_bundle().unwrap();
	assert_eq!(after.as_object().unwrap().len(), 7);
	for name in ["protocol", "capture", "terminal", "directory"] {
		assert_eq!(after[name], before[name], "{name}");
	}
	for (name, bytes, digest) in [
		(
			"manager",
			59902,
			"744dd705f91f8838e9d02bf2d1ce849ccf1bcc7f41a4d044a2ccdd342a629846",
		),
		(
			"native",
			13047,
			"88002220d2137e3a519070175aebea226967eb7e2cb6d7c5af807e5ec2af3166",
		),
		(
			"custody",
			51852,
			"0c2aa18f93eaaf2a67cc1a4972549ba0fc501cdd7e5f9d892e76431a7ea2a2fb",
		),
	] {
		let raw = after[name].as_str().unwrap();
		assert_eq!(raw.len(), bytes, "{name}");
		assert_eq!(sha256(raw.as_bytes()), digest, "{name}");
		assert_ne!(after[name], before[name], "{name}");
	}
	assert_eq!(after["manager"], manager_source().unwrap());
	assert_eq!(
		before,
		super::super::hia_native_read_success_contract::source_bundle()
	);
}

#[test]
fn installed_success_declaration_refuses_unknown_and_crossed_domains() {
	declaration(DECLARATION).unwrap();
	for (pointer, value) in [
		(
			"/schema",
			json!("hepta.hia.native-read-installed-success-source-projection.v2"),
		),
		("/profile", json!(INSTALLATION_PROFILE)),
		(
			"/manager_scope",
			json!("system-manager-installed-gateway-v1"),
		),
		("/installation_profile", json!(PROFILE)),
	] {
		let mut input: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
		*input.pointer_mut(pointer).unwrap() = value;
		assert!(declaration(&serde_json::to_string(&input).unwrap()).is_err());
	}
	for pointer in [
		"",
		"/sources",
		"/sources/manager",
		"/sources/native/patches/0",
	] {
		let mut input: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
		input
			.pointer_mut(pointer)
			.unwrap()
			.as_object_mut()
			.unwrap()
			.insert("extra_authority".into(), json!(true));
		assert!(
			declaration(&serde_json::to_string(&input).unwrap()).is_err(),
			"{pointer}"
		);
	}
	let duplicate = DECLARATION.replacen(
		"\"manager_scope\":",
		"\"manager_scope\":\"system-manager-installed-gateway-success-v1\",\"manager_scope\":",
		1,
	);
	assert!(declaration(&duplicate).is_err());
}

#[test]
fn installed_success_requires_original_bytes_and_every_unique_anchor() {
	let original = include_str!("hia_native_read_success_manager.py");
	let selected = declaration(DECLARATION).unwrap();
	project(original, &selected.sources.manager).unwrap();
	assert!(project(&(original.to_owned() + "\n"), &selected.sources.manager).is_err());
	let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
	changed["sources"]["manager"]["patches"][0]["before"] = json!("absent_original_anchor");
	let selected = declaration(&serde_json::to_string(&changed).unwrap()).unwrap();
	assert!(project(original, &selected.sources.manager).is_err());
	let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
	changed["sources"]["manager"]["patches"][0]["before"] = json!("def ");
	let selected = declaration(&serde_json::to_string(&changed).unwrap()).unwrap();
	assert!(project(original, &selected.sources.manager).is_err());
	let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
	changed["sources"]["manager"]["patches"][0]["after"] = json!("");
	let selected = declaration(&serde_json::to_string(&changed).unwrap()).unwrap();
	assert!(project(original, &selected.sources.manager).is_err());
}

#[test]
fn installed_success_requires_complete_projected_bytes_not_only_new_profile() {
	for (key, value) in [
		("output_bytes", json!(59903)),
		("output_sha256", json!("0".repeat(64))),
		("source_bytes", json!(0)),
		("source_sha256", json!("0".repeat(64))),
		("patches", json!([])),
	] {
		let mut changed: serde_json::Value = serde_json::from_str(DECLARATION).unwrap();
		changed["sources"]["manager"][key] = value;
		let selected = declaration(&serde_json::to_string(&changed).unwrap()).unwrap();
		assert!(
			project(
				include_str!("hia_native_read_success_manager.py"),
				&selected.sources.manager
			)
			.is_err(),
			"{key}"
		);
	}
}

#[cfg(unix)]
#[test]
fn installed_success_python_controls_use_the_actual_rust_source_bundle() {
	use std::io::Write;
	use std::process::{Command, Stdio};
	let bundle = json!({
		"selected": source_bundle().unwrap(),
		"original": super::super::hia_native_read_success_contract::source_bundle(),
		"declaration": serde_json::from_str::<serde_json::Value>(DECLARATION).unwrap(),
		"jobs": include_str!("jobs.rs"),
	});
	let mut child = Command::new("python3")
		.args([
			"-I",
			"-S",
			"-B",
			"-c",
			include_str!("hia_native_read_installed_success_tests.py"),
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
		.write_all(&serde_json::to_vec(&bundle).unwrap())
		.unwrap();
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let stderr = String::from_utf8(output.stderr).unwrap();
	assert!(stderr.contains("Ran 13 tests"), "{stderr}");
	assert!(!stderr.contains("skipped"), "{stderr}");
}
