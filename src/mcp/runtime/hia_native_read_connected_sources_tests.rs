// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Original-source and finite custody controls, not business qualification.
use super::*;
use serde_json::{json, Value};

#[test]
fn native_connected_selection_binds_every_original_and_projected_source() {
	let original = super::super::super::jobs::connected_worker_original_start();
	let selected = selection(original).unwrap();
	selected.validate().unwrap();
	assert_eq!(selected.source_sha256, sha256(SOURCE.as_bytes()));
	assert_eq!(
		selected.reference_bundle_sha256,
		sha256(super::super::entry_bundle().unwrap().as_bytes())
	);
	assert_eq!(
		selected.projected_process_sha256,
		sha256(projected_process().unwrap().as_bytes())
	);
	assert_eq!(
		selected.projected_job_sha256,
		sha256(projected_job().unwrap().as_bytes())
	);
	assert_eq!(
		selected.projected_start_sha256,
		sha256(projected_start(original).unwrap().as_bytes())
	);
	assert_eq!(selected.original_start_sha256, sha256(original.as_bytes()));
	assert_eq!(first_admission(None).unwrap(), Some(selected));
}

#[test]
fn native_connected_selection_is_closed_and_cannot_import_legacy_or_unknown_fields() {
	let selected = selection(super::super::super::jobs::connected_worker_original_start()).unwrap();
	let value = serde_json::to_value(&selected).unwrap();
	for key in value.as_object().unwrap().keys() {
		let mut missing = value.clone();
		missing.as_object_mut().unwrap().remove(key);
		assert!(
			serde_json::from_value::<Selection>(missing).is_err(),
			"{key}"
		);
		let mut changed = value.clone();
		changed[key] = if key == "protocol" {
			json!(2)
		} else {
			json!("f".repeat(64))
		};
		if let Ok(parsed) = serde_json::from_value::<Selection>(changed) {
			assert!(parsed.validate().is_err(), "{key}");
		}
	}
	for (field, invalid) in [
		(
			"schema",
			json!("hepta.hia.worker-connected-exec.selection.v2"),
		),
		("protocol", json!(true)),
		("protocol", Value::Null),
		("manager_scope", json!("system")),
	] {
		let mut changed = value.clone();
		changed[field] = invalid;
		if let Ok(parsed) = serde_json::from_value::<Selection>(changed) {
			assert!(parsed.validate().is_err(), "{field}");
		}
	}
	let mut extra = value.clone();
	extra["other_source"] = json!("not admitted");
	assert!(serde_json::from_value::<Selection>(extra).is_err());
	let text = serde_json::to_string(&selected).unwrap();
	let duplicate = format!("{{\"protocol\":1,{}", &text[1..]);
	assert!(serde_json::from_str::<Selection>(&duplicate).is_err());
}

#[test]
fn native_connected_projection_reverses_to_both_complete_original_modules() {
	for (original, projected, patches) in [
		(PROCESS, projected_process().unwrap(), PROCESS_PATCHES),
		(JOB, projected_job().unwrap(), JOB_PATCHES),
	] {
		let mut inverse = projected;
		for (before, after) in patches.iter().rev() {
			assert_eq!(inverse.matches(after).count(), 1);
			inverse = inverse.replacen(after, before, 1);
		}
		assert_eq!(inverse.as_bytes(), original.as_bytes());
		assert!(project(
			&format!("{original}\n"),
			&sha256(original.as_bytes()),
			patches
		)
		.is_err());
	}
	let start = super::super::super::jobs::connected_worker_original_start();
	assert!(launch_sources(&format!("{start}\n")).is_err());
	let (entry, projected) = launch_sources(start).unwrap();
	assert!(entry.starts_with(include_str!("hia_worker_entry.py")));
	assert_eq!(
		entry
			.matches("def run_hia_native_read_connected_job():")
			.count(),
		1
	);
	assert_eq!(
		entry
			.matches("def execute_native_read_connected_process(")
			.count(),
		1
	);
	assert!(!entry.contains("class HiaConnectedWorkerChild"));
	assert_eq!(
		projected
			.matches("raise SystemExit(run_hia_native_read_connected_job())")
			.count(),
		1
	);
	assert_eq!(
		projected.replace(
			"run_hia_native_read_connected_job()",
			"run_hia_native_read_job()"
		),
		super::super::start_code(start).unwrap()
	);
}

#[test]
fn native_original_owner_keeps_absence_and_explicit_protocol_cannot_be_null_or_legacy() {
	use super::super::super::hia_native_read_release::{tests::fixture, NativeReadOwner};
	let (_, mut owner) = fixture();
	let before = serde_json::to_value(&owner).unwrap();
	assert!(before.get("execution_protocol").is_none());
	owner.validate().unwrap();
	owner.execution_protocol = first_admission(None).unwrap();
	owner.validate().unwrap();
	let value = serde_json::to_value(&owner).unwrap();
	let restored: NativeReadOwner = serde_json::from_value(value.clone()).unwrap();
	restored.validate().unwrap();
	assert_eq!(restored.execution_protocol, owner.execution_protocol);
	let mut without = value.clone();
	without
		.as_object_mut()
		.unwrap()
		.remove("execution_protocol");
	assert_eq!(without, before);
	let mut null = value.clone();
	null["execution_protocol"] = Value::Null;
	assert!(serde_json::from_value::<NativeReadOwner>(null).is_err());
	let mut legacy = value;
	legacy["execution_protocol"] = serde_json::to_value(
		super::super::super::hia_release_selection::connected::first_admission(None)
			.unwrap()
			.unwrap(),
	)
	.unwrap();
	assert!(serde_json::from_value::<NativeReadOwner>(legacy).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn native_connected_original_pipes_and_exec_stop_finite_controls() {
	use std::fs;
	let directory = tempfile::tempdir().unwrap();
	for (name, source) in [
		("hia_worker_entry.py", include_str!("hia_worker_entry.py")),
		(
			"hia_native_read_pipe.py",
			include_str!("hia_native_read_pipe.py"),
		),
		(
			"hia_native_read_evidence.py",
			include_str!("hia_native_read_evidence.py"),
		),
		(
			"hia_native_read_entry.py",
			include_str!("hia_native_read_entry.py"),
		),
		(
			"hia_native_read_process.py",
			include_str!("hia_native_read_process.py"),
		),
		(
			"hia_native_read_job.py",
			include_str!("hia_native_read_job.py"),
		),
		(
			"hia_native_read_entry_process_tests.py",
			include_str!("hia_native_read_entry_process_tests.py"),
		),
		("hia_native_read_connected_exec.py", SOURCE),
		(
			"hia_native_read_connected_exec_tests.py",
			include_str!("hia_native_read_connected_exec_tests.py"),
		),
	] {
		fs::write(directory.path().join(name), source).unwrap();
	}
	let original = super::super::super::jobs::connected_worker_original_start();
	fs::write(
		directory.path().join("PROJECTED_process.py"),
		projected_process().unwrap(),
	)
	.unwrap();
	fs::write(
		directory.path().join("PROJECTED_job.py"),
		projected_job().unwrap(),
	)
	.unwrap();
	fs::write(
		directory.path().join("SELECTION.json"),
		serde_json::to_vec(&selection(original).unwrap()).unwrap(),
	)
	.unwrap();
	fs::write(
		directory.path().join("ENTRY_BUNDLE.py"),
		launch_sources(original).unwrap().0,
	)
	.unwrap();
	run_python_controls(
		directory.path(),
		"hia_native_read_connected_exec_tests.py",
		31,
	);
}

#[cfg(target_os = "linux")]
fn run_python_controls(directory: &std::path::Path, name: &str, expected: u64) {
	use std::fs::{self, File};
	use std::os::unix::process::CommandExt;
	use std::process::{Command, Stdio};
	use std::time::{Duration, Instant};
	let stdout = directory.join(format!("{name}.stdout"));
	let stderr = directory.join(format!("{name}.stderr"));
	let mut child = Command::new("/usr/bin/python3")
		.args(["-I", "-B"])
		.arg(directory.join(name))
		.current_dir(directory)
		.stdin(Stdio::null())
		.stdout(File::create(&stdout).unwrap())
		.stderr(File::create(&stderr).unwrap())
		.process_group(0)
		.spawn()
		.unwrap();
	let deadline = Instant::now() + Duration::from_secs(60);
	let status = loop {
		match child.try_wait() {
			Ok(Some(status)) => break status,
			Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
			Ok(None) => {
				// Original handle just confirmed its leader remains unreaped.
				unsafe {
					libc::kill(-(child.id() as i32), libc::SIGKILL);
				}
				let _ = child.wait();
				panic!("finite NativeRead control {name} exceeded its deadline");
			}
			Err(error) => panic!("NativeRead control {name} wait unconfirmed: {error}"),
		}
	};
	let errors = fs::read_to_string(&stderr).unwrap();
	assert!(status.success(), "{name}: {status}\n{errors}");
	let raw = fs::read_to_string(&stdout).unwrap();
	let result: Value = serde_json::from_str(raw.lines().last().unwrap()).unwrap();
	assert_eq!(result["tests_run"], expected);
	for field in ["failures", "errors", "skips"] {
		assert_eq!(result[field], 0, "{field}");
	}
	assert_eq!(result["native_business_executed"], false);
	assert_eq!(result["manager_qualification"], false);
}

#[test]
fn native_observation_protocols_bind_original_owner_and_refuse_absence_null_or_mixing() {
	use super::super::super::hia_native_read_release::tests::fixture;
	use super::super::super::hia_release_binding::{
		validate_observed_execution_protocols, OriginalReleaseOwner,
	};
	let (_, mut owner) = fixture();
	validate_observed_execution_protocols(&owner, &json!({})).unwrap();
	assert!(owner.legacy_execution_protocol().is_none());
	assert!(owner.native_read_execution_protocol().is_none());
	owner.execution_protocol = first_admission(None).unwrap();
	let expected = json!({"hia_native_read_execution_protocol":owner.execution_protocol});
	validate_observed_execution_protocols(&owner, &expected).unwrap();
	assert_eq!(
		owner.native_read_execution_protocol(),
		owner.execution_protocol.as_ref()
	);
	for value in [
		Value::Null,
		json!([]),
		json!({}),
		json!({"hia_native_read_execution_protocol":null}),
		json!({"hia_worker_execution_protocol":null}),
	] {
		assert!(validate_observed_execution_protocols(&owner, &value).is_err());
	}
	let legacy =
		super::super::super::hia_release_selection::connected::first_admission(None).unwrap();
	let mut mixed = expected.clone();
	mixed["hia_worker_execution_protocol"] = serde_json::to_value(legacy).unwrap();
	assert!(validate_observed_execution_protocols(&owner, &mixed).is_err());
	let mut changed = expected.clone();
	changed["hia_native_read_execution_protocol"]["source_sha256"] = json!("f".repeat(64));
	assert!(validate_observed_execution_protocols(&owner, &changed).is_err());
	let mut extra = expected.clone();
	extra["hia_native_read_execution_protocol"]["extra"] = json!(true);
	assert!(validate_observed_execution_protocols(&owner, &extra).is_err());
	owner.execution_protocol = None;
	assert!(validate_observed_execution_protocols(&owner, &expected).is_err());
	validate_observed_execution_protocols(&owner, &json!({})).unwrap();
}

#[cfg(unix)]
#[test]
fn native_connected_complete_literals_preserve_all_original_bytes_without_evaluation() {
	use std::process::{Command, Stdio};
	use std::time::{Duration, Instant};
	let original = super::super::super::jobs::connected_worker_original_start();
	let (entry, _) = launch_sources(original).unwrap();
	let mut inputs = vec![
		("".to_owned(), "".to_owned()),
		(
			"line\n\"quotes\"\n\\path\\".to_owned(),
			"hépta 🦀\n".to_owned(),
		),
		(
			"'''\"\"\"\\\n''\\\"\"\"tail\\".to_owned(),
			"\r\n\r\0".to_owned(),
		),
		(
			"'''; __import__('os')._exit(91); #\n\"\"\"".to_owned(),
			"\\\ntrailing quote'".to_owned(),
		),
	];
	inputs.push((entry, include_str!("hia_worker_terminal.py").to_owned()));
	let cases: Vec<_> = inputs
		.iter()
		.map(|(entry, terminal)| {
			serde_json::json!({
				"source": complete_launch_source(entry, terminal, "").unwrap(),
				"entry": entry,
				"terminal": terminal
			})
		})
		.collect();
	let script = r#"import json, sys
rows = json.load(sys.stdin)
for row in rows:
    scope = {}
    exec(compile(row["source"], "<literal-byte-control>", "exec",
                 dont_inherit=True, optimize=0), {"__builtins__": {}}, scope)
    assert set(scope) == {"HIA_WORKER_ENTRY_SOURCE", "HIA_WORKER_TERMINAL_SOURCE"}
    assert scope["HIA_WORKER_ENTRY_SOURCE"].encode("utf-8") == row["entry"].encode("utf-8")
    assert scope["HIA_WORKER_TERMINAL_SOURCE"].encode("utf-8") == row["terminal"].encode("utf-8")
print(len(rows))
"#;
	let mut child = Command::new("python3")
		.args(["-I", "-S", "-B", "-c", script])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	let deadline = Instant::now() + Duration::from_secs(5);
	serde_json::to_writer(child.stdin.take().unwrap(), &cases).unwrap();
	loop {
		if child.try_wait().unwrap().is_some() {
			break;
		}
		if Instant::now() >= deadline {
			let kill = child.kill();
			let wait = child.wait();
			panic!("literal byte control exceeded deadline: kill={kill:?}, wait={wait:?}");
		}
		std::thread::sleep(Duration::from_millis(5));
	}
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"{}",
		String::from_utf8_lossy(&output.stderr)
	);
	assert!(output.stderr.is_empty());
	assert_eq!(output.stdout, format!("{}\n", cases.len()).as_bytes());
}
