// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;

#[test]
fn native_read_keeps_original_parent_and_supervisor_publication() {
	let original = super::super::jobs::original_start_for_native_read_tests();
	let adapted = start_code(original).unwrap();
	let marker = "runner = r'''#!/usr/bin/env python3\n";
	let end = "\nrunner_path = job / \"runner.py\"\n";
	assert_eq!(
		original.split_once(marker).unwrap().0,
		adapted.split_once(marker).unwrap().0
	);
	assert_eq!(
		original.split_once(end).unwrap().1,
		adapted.split_once(end).unwrap().1
	);
	let prefix = original
		.split_once(marker)
		.unwrap()
		.1
		.split_once("out = open(job / \"stdout.log\", \"ab\", buffering=0)\n")
		.unwrap()
		.0;
	assert!(adapted.split_once(marker).unwrap().1.starts_with(prefix));
	assert_eq!(
		adapted
			.matches("raise SystemExit(run_hia_native_read_job())")
			.count(),
		1
	);
	assert!(!adapted.contains("out = open(job / \"stdout.log\", \"ab\", buffering=0)"));
}

#[test]
fn native_read_refuses_any_original_launcher_drift() {
	let original = super::super::jobs::original_start_for_native_read_tests();
	for altered in [
		format!("{original}\n"),
		original.replace("KillMode", "KillChanged"),
		original.replace("O_EXCL", "O_TRUNC"),
	] {
		assert_ne!(altered, original);
		assert!(start_code(&altered).is_err());
	}
}

#[test]
fn native_read_source_order_retains_original_custody() {
	let entry = entry_bundle().unwrap();
	assert!(entry.starts_with(include_str!("hia_worker_entry.py")));
	for name in [
		"def prepare_hia_native_read_entry(",
		"def execute_native_read_process(",
		"def run_hia_native_read_job(",
	] {
		assert_eq!(entry.matches(name).count(), 1);
	}
	let without_manager = custody(false).unwrap();
	assert!(without_manager.starts_with(include_str!("hia_worker_terminal_custody.py")));
	assert!(without_manager.ends_with(include_str!("hia_native_read_worker_terminal_custody.py")));
	let with_manager = custody(true).unwrap();
	assert!(with_manager.starts_with(&without_manager));
	assert!(with_manager.ends_with(include_str!("hia_worker_system_manager_custody.py")));
}

#[test]
fn native_read_manager_receives_the_complete_pinned_launcher() {
	let original = super::super::jobs::original_start_for_native_read_tests();
	let source = start_code(original).unwrap();
	assert_eq!(source.len(), 25224);
	assert_eq!(
		sha256(source.as_bytes()),
		super::super::hia_native_read_success_contract::START_SHA256
	);
	assert_ne!(sha256(source.as_bytes()), sha256(original.as_bytes()));
}

#[cfg(target_os = "linux")]
#[test]
fn native_read_original_pipe_process_and_publication_controls() {
	use std::fs;
	let directory = tempfile::tempdir().unwrap();
	for (name, source) in [
		("jobs.rs", include_str!("jobs.rs")),
		("hia_worker_entry.py", include_str!("hia_worker_entry.py")),
		(
			"hia_native_read_pipe.py",
			include_str!("hia_native_read_pipe.py"),
		),
		(
			"hia_native_read_pipe_tests.py",
			include_str!("hia_native_read_pipe_tests.py"),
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
			"hia_native_read_entry_process_tests.py",
			include_str!("hia_native_read_entry_process_tests.py"),
		),
		(
			"hia_native_read_job.py",
			include_str!("hia_native_read_job.py"),
		),
		(
			"hia_native_read_job_tests.py",
			include_str!("hia_native_read_job_tests.py"),
		),
	] {
		fs::write(directory.path().join(name), source).unwrap();
	}
	for (name, expected) in [
		("hia_native_read_pipe_tests.py", 31),
		("hia_native_read_entry_process_tests.py", 45),
		("hia_native_read_job_tests.py", 67),
	] {
		run_python_controls(directory.path(), name, expected);
	}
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
				// This handle has just confirmed its original leader is unreaped.
				unsafe {
					libc::kill(-(child.id() as i32), libc::SIGKILL);
				}
				let _ = child.wait();
				panic!("original Python control {name} exceeded its finite deadline");
			}
			Err(error) => panic!("original Python control {name} wait is unconfirmed: {error}"),
		}
	};
	let errors = fs::read_to_string(&stderr).unwrap();
	assert!(status.success(), "{name}: {status}\n{errors}");
	let raw = fs::read_to_string(&stdout).unwrap();
	let result: serde_json::Value = serde_json::from_str(raw.lines().last().unwrap()).unwrap();
	assert_eq!(result["tests_run"], expected, "{name}");
	for field in ["failures", "errors", "skips"] {
		assert_eq!(result[field], 0, "{name}:{field}");
	}
}
