// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Failure context uses existing bounded observations without authority or raw data.
use super::*;

fn observation(terminal: &Result<bool>) -> ProofFailureObservation<'_> {
	ProofFailureObservation {
		pid_present: true,
		pidfd_present: true,
		pidfd_errno: None,
		initial_identity_present: true,
		initial_argv_empty: Some(false),
		initial_error: None,
		readiness_entered: false,
		identity_matches: Some((true, true, true)),
		terminal,
	}
}

#[test]
fn initial_proc_errno_is_retained_without_displaying_error_context() {
	let error: anyhow::Error = std::io::Error::from_raw_os_error(libc::ENOENT).into();
	let error = error.context("private-profile-and-argv-canary");
	let terminal = Ok(false);
	let mut value = observation(&terminal);
	value.initial_identity_present = false;
	value.initial_argv_empty = None;
	value.initial_error = Some(&error);
	value.identity_matches = None;
	let context = value.description();
	assert!(context.contains("initial_identity_present=false"));
	assert!(context.contains("initial_io_kind=Some(NotFound)"));
	assert!(context.contains(&format!("initial_errno=Some({})", libc::ENOENT)));
	assert!(context.contains("uid_match=None executable_match=None argv_match=None"));
	assert!(context.contains("terminal=running"));
	assert!(!context.contains("private-profile-and-argv-canary"));
	assert!(context.len() <= 512);
}

#[test]
fn pidfd_failure_and_readiness_error_keep_separate_bounded_fields() {
	let running = Ok(false);
	let mut value = observation(&running);
	value.pidfd_present = false;
	value.pidfd_errno = Some(libc::ENOSYS);
	let context = value.description();
	assert!(context.contains("pidfd_present=false"));
	assert!(context.contains(&format!("pidfd_errno=Some({})", libc::ENOSYS)));
	assert!(context.contains("readiness_entered=false"));
	assert!(context.len() <= 512);
	let error: anyhow::Error = std::io::Error::from_raw_os_error(libc::EACCES).into();
	let terminal = Err(error.context("unreported-credential-canary"));
	let mut value = observation(&terminal);
	value.initial_argv_empty = Some(true);
	value.readiness_entered = true;
	value.identity_matches = None;
	let context = value.description();
	assert!(context.contains("pidfd_present=true pidfd_errno=None"));
	assert!(context.contains("initial_argv_empty=Some(true)"));
	assert!(context.contains("readiness_entered=true"));
	assert!(context.contains("terminal=error terminal_io_kind=Some(PermissionDenied)"));
	assert!(context.contains(&format!("terminal_errno=Some({})", libc::EACCES)));
	assert!(!context.contains("unreported-credential-canary"));
	assert!(context.len() <= 512);
}

#[test]
fn non_io_errors_never_echo_unbounded_messages_and_match_fields_stay_independent() {
	let secret = "unbounded-private-argv-canary".repeat(1000);
	let initial = anyhow!(secret.clone());
	let terminal = Err(anyhow!(secret.clone()));
	let mut value = observation(&terminal);
	value.initial_identity_present = false;
	value.initial_argv_empty = None;
	value.initial_error = Some(&initial);
	value.identity_matches = None;
	let context = value.description();
	assert!(context.contains("initial_io_kind=None initial_errno=None"));
	assert!(context.contains("terminal=error terminal_io_kind=None terminal_errno=None"));
	assert!(!context.contains("unbounded-private-argv-canary"));
	assert!(context.len() <= 512);
	let running = Ok(false);
	let mut mismatch = observation(&running);
	mismatch.identity_matches = Some((false, true, false));
	let context = mismatch.description();
	assert!(context
		.contains("uid_match=Some(false) executable_match=Some(true) argv_match=Some(false)"));
	assert!(context.len() <= 512);
}

#[test]
fn terminal_and_running_are_distinct_and_missing_pid_does_not_invent_errno() {
	let running = Ok(false);
	let terminal = Ok(true);
	assert!(observation(&running)
		.description()
		.contains("terminal=running"));
	assert!(observation(&terminal)
		.description()
		.contains("terminal=terminal"));
	let mut value = observation(&running);
	value.pid_present = false;
	value.pidfd_present = false;
	value.identity_matches = None;
	let context = value.description();
	assert!(context.starts_with("pid_present=false pidfd_present=false pidfd_errno=None"));
	assert!(context.len() <= 512);
}
