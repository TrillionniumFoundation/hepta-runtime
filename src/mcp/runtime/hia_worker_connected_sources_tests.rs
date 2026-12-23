// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Complete-source transport controls; no Worker workload is executed.
use super::*;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn connected_transport_refuses_source_outside_its_fixed_extent() {
	assert!(launch_transport("").is_err());
	assert!(launch_transport(&"x".repeat(262145)).is_err());
}

#[test]
fn connected_transport_retains_the_complete_source_length_and_digest() {
	let source = "value = 'hépta'\n# complete source tail\n";
	let packed = launch_transport(source).expect("bounded transport");
	assert!(packed.len() + 1 <= 131072);
	assert!(packed.contains(&format!(", {}, ", source.len())));
	assert!(packed.contains(&digest(source)));
	assert!(packed.starts_with(projection_literal("_HC_LAUNCH_DECODER").expect("fixed decoder")));
}

#[cfg(unix)]
#[test]
fn rust_encoded_complete_worker_sources_decode_in_isolated_python() {
	let original = super::super::super::jobs::connected_worker_original_start();
	let (entry, start) = launch_sources(original).expect("complete compiled source");
	let complete = format!(
		"HIA_WORKER_ENTRY_SOURCE = {}\nHIA_WORKER_TERMINAL_SOURCE = {}\n{}",
		serde_json::to_string(&entry).expect("entry"),
		serde_json::to_string(include_str!("hia_worker_terminal.py")).expect("terminal"),
		start
	);
	let packed = launch_transport(&complete).expect("bounded complete transport");
	let audit = r#"import builtins, hashlib
def compile(raw, filename, mode, *, dont_inherit, optimize):
    assert type(raw) is bytes and mode == "exec" and dont_inherit is True and optimize == 0
    print(str(len(raw)) + " " + hashlib.sha256(raw).hexdigest(), flush=True)
    return builtins.compile("pass", filename, "exec", dont_inherit=True, optimize=0)
"#;
	let script = format!("{audit}{packed}");
	assert!(script.len() + 1 <= 131072);
	let mut child = Command::new("python3")
		.args(["-I", "-S", "-B", "-c", &script])
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.expect("isolated standard-library decoder");
	let deadline = Instant::now() + Duration::from_secs(5);
	loop {
		if child.try_wait().expect("decoder status").is_some() {
			break;
		}
		if Instant::now() >= deadline {
			let kill = child.kill();
			let wait = child.wait();
			panic!("bounded decoder did not exit: kill={kill:?}, wait={wait:?}");
		}
		std::thread::sleep(Duration::from_millis(5));
	}
	let output = child.wait_with_output().expect("complete decoder output");
	assert!(
		output.status.success(),
		"{}",
		String::from_utf8_lossy(&output.stderr)
	);
	assert!(output.stderr.is_empty());
	assert_eq!(
		output.stdout,
		format!("{} {}\n", complete.len(), digest(&complete)).as_bytes()
	);
}

#[test]
fn native_read_transport_does_not_select_a_legacy_execution_protocol() {
	assert!(super::super::launch_source_transport(
		super::super::ReleaseVersion::NativeReadV2,
		true,
		"pass\n".to_owned(),
	)
	.is_err());
}

#[test]
fn retained_legacy_launch_without_connected_selection_keeps_exact_bytes() {
	let original = "value = 'hépta'\n# retained unselected Legacy source\n".to_owned();
	let returned = super::super::launch_source_transport(
		super::super::ReleaseVersion::LegacyV1,
		false,
		original.clone(),
	)
	.expect("retained original transport");
	assert_eq!(returned.as_bytes(), original.as_bytes());
	let selected = super::super::launch_source_transport(
		super::super::ReleaseVersion::LegacyV1,
		true,
		original.clone(),
	)
	.expect("existing connected transport");
	assert_eq!(selected, launch_transport(&original).unwrap());
}

#[test]
fn native_read_transport_keeps_the_original_complete_source_bound() {
	for source in [String::new(), "x".repeat(262145)] {
		assert!(super::super::launch_source_transport(
			super::super::ReleaseVersion::NativeReadV2,
			false,
			source,
		)
		.is_err());
	}
}

#[cfg(unix)]
#[test]
fn complete_native_read_launches_decode_with_original_directory_wrapper() {
	use super::super::super::hia_native_read_sources as native;
	use super::super::super::hia_release_terminal_profile::{self, ManagerScope};
	use super::super::super::jobs;
	use std::fs;

	let original = jobs::connected_worker_original_start();
	let entry = native::entry_bundle().expect("complete original native Read entry");
	let source = native::start_code(original).expect("original native Read supervisor");
	let directory = tempfile::tempdir().expect("private transport observation");
	let audit = r#"import builtins, hashlib, pathlib, sys
expected = pathlib.Path(sys.argv[1]).read_bytes()
def compile(raw, filename, mode, *, dont_inherit, optimize):
    assert type(raw) is bytes and mode == "exec" and dont_inherit is True and optimize == 0
    assert raw == expected
    print(str(len(raw)) + " " + hashlib.sha256(raw).hexdigest(), flush=True)
    return builtins.compile("pass", filename, "exec", dont_inherit=True, optimize=0)
"#;
	for (index, scope) in [
		None,
		Some(ManagerScope::SystemManagerOwnedParentV1),
		Some(ManagerScope::SystemManagerOwnedParentSudoNV1),
		Some(ManagerScope::SystemManagerInstalledGatewayV1),
		Some(ManagerScope::SystemManagerOwnedParentSuccessSudoNV1),
	]
	.into_iter()
	.enumerate()
	{
		let start = match scope {
			Some(scope) => hia_release_terminal_profile::manager_launch_code_for(&source, scope)
				.expect("complete original manager transport"),
			None => source.clone(),
		};
		let complete = format!(
			"HIA_WORKER_ENTRY_SOURCE = {}\nHIA_WORKER_TERMINAL_SOURCE = {}\n{}",
			serde_json::to_string(&entry).expect("entry"),
			serde_json::to_string(include_str!("hia_worker_terminal.py")).expect("terminal"),
			start
		);
		assert!(
			complete.len() + 1 > 131072,
			"control must retain the original oversized native Read argument"
		);
		let packed = super::super::launch_source_transport(
			super::super::ReleaseVersion::NativeReadV2,
			false,
			complete.clone(),
		)
		.expect("bounded full native Read transport");
		let wrapped = format!(
			"REMOTE_DIRECTORY_SOURCE = {}\nexec(REMOTE_DIRECTORY_SOURCE)\n{}",
			serde_json::to_string(jobs::PRIVATE_DIRECTORY_CODE).expect("original directory source"),
			packed
		);
		let script = format!("{audit}{wrapped}");
		assert!(wrapped.len() + 1 <= 131072);
		assert!(script.len() + 1 <= 131072);
		let expected = directory.path().join(format!("source-{index}.py"));
		fs::write(&expected, complete.as_bytes()).expect("complete expected source");
		let mut child = Command::new("python3")
			.args(["-I", "-S", "-B", "-c", &script])
			.arg(&expected)
			.stdin(Stdio::null())
			.stdout(Stdio::piped())
			.stderr(Stdio::piped())
			.spawn()
			.expect("actual bounded isolated argument");
		let deadline = Instant::now() + Duration::from_secs(5);
		loop {
			if child.try_wait().expect("decoder status").is_some() {
				break;
			}
			if Instant::now() >= deadline {
				let kill = child.kill();
				let wait = child.wait();
				panic!("native Read decoder exceeded its deadline: kill={kill:?}, wait={wait:?}");
			}
			std::thread::sleep(Duration::from_millis(5));
		}
		let output = child.wait_with_output().expect("complete decoder output");
		assert!(
			output.status.success(),
			"case {index}: {}",
			String::from_utf8_lossy(&output.stderr)
		);
		assert!(output.stderr.is_empty());
		assert_eq!(
			output.stdout,
			format!("{} {}\n", complete.len(), digest(&complete)).as_bytes()
		);
	}
}

#[test]
fn connected_source_digest_matches_published_sha256_vectors() {
	assert_eq!(
		digest(""),
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	);
	assert_eq!(
		digest("abc"),
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	);
}
