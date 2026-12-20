// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Retained main-v2 inline controls; the active launcher uses the staged-source controls.
#[cfg(unix)]
use super::*;

#[cfg(unix)]
#[test]
fn inline_runner_argument_preserves_current_source_and_process_contract() {
	use std::process::{Command, Stdio};

	let mut sources = retirement_compiled_sources();
	validate_retirement_compiled_sources(&sources).unwrap();
	let retained_start = include_str!("fixtures/start_inline_qualified_v2.py");
	assert_eq!(
		retirement_digest_hex(&Sha256::digest(retained_start.as_bytes())),
		RETIREMENT_RETAINED_MAIN_V2_START_SHA256
	);
	sources["start"] = json!(retained_start);
	assert_eq!(
		retirement_closure_sha256(&sources).unwrap(),
		RETIREMENT_RETAINED_MAIN_V2_CLOSURE_SHA256
	);
	let payload = json!({
		"schema":"hepta.inline-runner-argument-controls.v1",
		"compiled_sources":sources,
	});
	let mut child = Command::new("python3")
		.args([
			"-I",
			"-S",
			"-B",
			"-c",
			include_str!("jobs_inline_argument_controls.py"),
		])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	serde_json::to_writer(child.stdin.take().unwrap(), &payload).unwrap();
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"compiled inline argument controls failed:\n{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
	let report: Value = serde_json::from_slice(&output.stdout).unwrap();
	assert_eq!(report["all_passed"], true);
	assert_eq!(report["methods"], 5);
	assert_eq!(report["failures"], 0);
	assert_eq!(report["errors"], 0);
	assert_eq!(report["skips"], 0);
	assert_eq!(
		report["compiled_source_sha256"].as_object().unwrap().len(),
		9
	);
	assert!(report["current_runner_bytes"].as_u64().unwrap() >= 128 * 1024);
	assert!(report["current_argument_bytes_with_nul"].as_u64().unwrap() <= 128 * 1024);
	assert_eq!(report["complete_worker_admission_exit"], 1);
}
