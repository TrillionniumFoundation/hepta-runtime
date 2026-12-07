// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Structured failure phases retain evidence without exposing remote contents.
use super::*;

#[cfg(unix)]
fn host() -> HostConfig {
	serde_json::from_value(serde_json::json!({
		"ssh_target": "never-connect.invalid", "remote_state_dir": "/private/state",
	}))
	.unwrap()
}

#[cfg(unix)]
#[test]
fn nonzero_and_malformed_ack_have_distinct_bounded_diagnostics() {
	use std::os::unix::process::ExitStatusExt;
	let output = std::process::Output {
		status: std::process::ExitStatus::from_raw(255 << 8),
		stdout: b"PRIVATE_STDOUT".to_vec(),
		stderr: b"PRIVATE_STDERR".to_vec(),
	};
	let error = decode_python_json::<serde_json::Value>(&host(), output).unwrap_err();
	let cause = bounded_failure(&error);
	assert_eq!(cause["phase"], "remote_exit");
	assert_eq!(cause["category"], "ssh_or_remote_nonzero");
	assert_eq!(cause["exit_code"], 255);
	assert!(!cause.to_string().contains("PRIVATE_"));
	assert!(format!("{error:#}").contains("PRIVATE_STDERR"));
	for (input, expected) in [
		(b"{".as_slice(), "json_eof"),
		(b"?".as_slice(), "json_syntax"),
	] {
		let output = std::process::Output {
			status: std::process::ExitStatus::from_raw(0),
			stdout: input.to_vec(),
			stderr: Vec::new(),
		};
		let error = decode_python_json::<serde_json::Value>(&host(), output).unwrap_err();
		assert_eq!(bounded_failure(&error)["phase"], "ack_decode");
		assert_eq!(bounded_failure(&error)["category"], expected);
	}
}

#[test]
fn capture_io_kind_is_retained_and_opaque_errors_stay_unclassified() {
	let error = capture_failure(anyhow::Error::new(std::io::Error::new(
		std::io::ErrorKind::ConnectionReset,
		"PRIVATE_CONNECTION_DETAILS",
	)));
	let cause = bounded_failure(&error);
	assert_eq!(cause["phase"], "ssh_capture");
	assert_eq!(cause["category"], "io_error");
	assert_eq!(cause["io_error_kind"], "ConnectionReset");
	assert!(!cause.to_string().contains("PRIVATE_"));
	let unknown = capture_failure(anyhow!("PRIVATE_ENTRY_OR_TRANSPORT_ERROR"));
	assert_eq!(
		bounded_failure(&unknown)["category"],
		"capture_error_unclassified"
	);
	assert!(!bounded_failure(&unknown).to_string().contains("PRIVATE_"));
	let external = anyhow!("PRIVATE_UNTYPED_ERROR");
	assert_eq!(bounded_failure(&external)["phase"], "unclassified");
}

#[tokio::test]
async fn typed_deadline_keeps_its_original_category() {
	let elapsed = tokio::time::timeout(Duration::ZERO, std::future::pending::<()>())
		.await
		.unwrap_err();
	let error = capture_failure(elapsed.into());
	let cause = bounded_failure(&error);
	assert_eq!(cause["phase"], "ssh_capture");
	assert_eq!(cause["category"], "deadline_exceeded");
}
