// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Pure decoder/typed-diagnostic controls; no SSH or child process is started.
use super::*;
use std::os::unix::process::ExitStatusExt;

fn host() -> HostConfig {
	serde_json::from_value(serde_json::json!({
		"ssh_target":"synthetic-host",
		"remote_state_dir":"/synthetic/state"
	}))
	.unwrap()
}

fn output(code: i32, stdout: &[u8], stderr: &[u8]) -> std::process::Output {
	std::process::Output {
		status: std::process::ExitStatus::from_raw(code << 8),
		stdout: stdout.to_vec(),
		stderr: stderr.to_vec(),
	}
}

#[test]
fn typed_boundary_is_not_inferred_from_an_error_message() {
	let raw = anyhow!("transport_capture_failed password=SECRET /private/path");
	assert_eq!(remote_failure_code(&raw), None);
	for (kind, expected) in [
		(RemoteFailureKind::Capture, "transport_capture_failed"),
		(RemoteFailureKind::NonzeroExit, "ssh_process_nonzero_exit"),
		(
			RemoteFailureKind::InvalidJson,
			"remote_response_invalid_json",
		),
	] {
		let error =
			classify_remote_failure(anyhow!("private input SECRET and /private/path"), kind)
				.context("owner context");
		assert_eq!(remote_failure_code(&error), Some(expected));
		assert!(!expected.contains("SECRET"));
		assert!(expected.len() < 64);
	}
}

#[test]
fn internal_error_display_remains_compatible_but_projection_is_static() {
	let error = classify_remote_failure(
		anyhow!("original internal diagnostic SECRET"),
		RemoteFailureKind::Capture,
	);
	assert_eq!(error.to_string(), "original internal diagnostic SECRET");
	assert_eq!(
		remote_failure_code(&error),
		Some("transport_capture_failed")
	);
}

#[test]
fn python_decoder_keeps_successful_json_unchanged() {
	let value: serde_json::Value =
		decode_python_json(&host(), output(0, br#"{"ok":true,"value":7}"#, b"")).unwrap();
	assert_eq!(value, serde_json::json!({"ok":true,"value":7}));
}

#[test]
fn python_decoder_distinguishes_ssh_exit_and_invalid_json() {
	for code in [1, 255] {
		let error = decode_python_json::<serde_json::Value>(
			&host(),
			output(code, b"PRIVATE STDOUT", b"password=SECRET /private/path"),
		)
		.unwrap_err();
		assert_eq!(
			remote_failure_code(&error),
			Some("ssh_process_nonzero_exit")
		);
	}
	let error =
		decode_python_json::<serde_json::Value>(&host(), output(0, b"not json SECRET", b""))
			.unwrap_err();
	assert_eq!(
		remote_failure_code(&error),
		Some("remote_response_invalid_json")
	);
}

#[test]
fn jobctl_decoder_uses_same_fixed_categories_without_spawning() {
	let value = decode_jobctl(output(0, br#"{"state":"running"}"#, b"")).unwrap();
	assert_eq!(value, serde_json::json!({"state":"running"}));
	let error = decode_jobctl(output(1, b"", b"SECRET")).unwrap_err();
	assert_eq!(
		remote_failure_code(&error),
		Some("ssh_process_nonzero_exit")
	);
	let error = decode_jobctl(output(0, b"SECRET", b"")).unwrap_err();
	assert_eq!(
		remote_failure_code(&error),
		Some("remote_response_invalid_json")
	);
}
