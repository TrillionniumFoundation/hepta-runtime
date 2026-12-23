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
	assert!(packed.len() < 131072);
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
	assert!(script.len() < 131072);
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
		assert!(wrapped.len() < 131072);
		assert!(script.len() < 131072);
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

#[cfg(unix)]
#[test]
fn explicit_native_connected_complete_source_obeys_original_transport_and_directory_bounds() {
	use super::super::super::hia_native_read_sources::connected as native;
	use super::super::super::jobs;
	use std::fs;
	let original = jobs::connected_worker_original_start();
	let (entry, start) = native::launch_sources(original).unwrap();
	let complete = format!(
		"HIA_WORKER_ENTRY_SOURCE = {}\nHIA_WORKER_TERMINAL_SOURCE = {}\n{}",
		serde_json::to_string(&entry).unwrap(),
		serde_json::to_string(include_str!("hia_worker_terminal.py")).unwrap(),
		start
	);
	assert!(complete.len() <= 262144);
	let packed = super::super::launch_source_transport(
		super::super::ReleaseVersion::NativeReadV2,
		false,
		complete.clone(),
	)
	.unwrap();
	let directory = tempfile::tempdir().unwrap();
	let expected = directory.path().join("native-connected-source.py");
	fs::write(&expected, complete.as_bytes()).unwrap();
	let audit = r#"import builtins, hashlib, pathlib, sys
expected = pathlib.Path(sys.argv[1]).read_bytes()
def compile(raw, filename, mode, *, dont_inherit, optimize):
    assert type(raw) is bytes and raw == expected
    assert mode == "exec" and dont_inherit is True and optimize == 0
    print(str(len(raw)) + " " + hashlib.sha256(raw).hexdigest(), flush=True)
    return builtins.compile("pass", filename, "exec", dont_inherit=True, optimize=0)
"#;
	let script = format!(
		"{audit}REMOTE_DIRECTORY_SOURCE = {}\nexec(REMOTE_DIRECTORY_SOURCE)\n{packed}",
		serde_json::to_string(jobs::PRIVATE_DIRECTORY_CODE).unwrap()
	);
	assert!(script.len() < 131072);
	let mut child = Command::new("python3")
		.args(["-I", "-S", "-B", "-c", &script])
		.arg(&expected)
		.stdin(Stdio::null())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	let deadline = Instant::now() + Duration::from_secs(5);
	loop {
		if child.try_wait().unwrap().is_some() {
			break;
		}
		if Instant::now() >= deadline {
			let kill = child.kill();
			let wait = child.wait();
			panic!("native connected decoder exceeded deadline: kill={kill:?}, wait={wait:?}");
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
	assert_eq!(
		output.stdout,
		format!("{} {}\n", complete.len(), digest(&complete)).as_bytes()
	);
}

#[test]
fn native_read_route_uses_its_own_codec_and_keeps_legacy_routes_exact() {
	use super::super::super::hia_native_read_sources as native;
	let source = "value = 'hépta'\n# exact source routing control\n".to_owned();
	let expected_native = native::launch_transport(&source).expect("native codec");
	let actual_native = super::super::launch_source_transport(
		super::super::ReleaseVersion::NativeReadV2,
		false,
		source.clone(),
	)
	.expect("explicit native transport route");
	assert_eq!(actual_native, expected_native);
	let expected_legacy = launch_transport(&source).expect("original legacy codec");
	assert_ne!(
		actual_native, expected_legacy,
		"NativeRead must not fall through to Legacy transport"
	);
	assert_eq!(
		super::super::launch_source_transport(
			super::super::ReleaseVersion::LegacyV1,
			true,
			source.clone(),
		)
		.unwrap(),
		expected_legacy,
	);
	assert_eq!(
		super::super::launch_source_transport(
			super::super::ReleaseVersion::LegacyV1,
			false,
			source.clone(),
		)
		.unwrap(),
		source,
	);
	assert!(super::super::launch_source_transport(
		super::super::ReleaseVersion::NativeReadV2,
		true,
		source,
	)
	.is_err());
}

#[test]
fn native_read_route_keeps_exact_complete_source_and_argument_extents() {
	use super::super::super::hia_native_read_sources as native;
	let maximum = "x".repeat(262144);
	let expected = native::launch_transport(&maximum).expect("inclusive original source bound");
	let actual = super::super::launch_source_transport(
		super::super::ReleaseVersion::NativeReadV2,
		false,
		maximum,
	)
	.unwrap();
	assert_eq!(actual, expected);
	assert!(actual.len() < 131072);
	for source in [String::new(), "x".repeat(262145)] {
		assert!(native::launch_transport(&source).is_err());
		assert!(super::super::launch_source_transport(
			super::super::ReleaseVersion::NativeReadV2,
			false,
			source.clone(),
		)
		.is_err());
		assert!(super::super::launch_source_transport(
			super::super::ReleaseVersion::NativeReadV2,
			true,
			source,
		)
		.is_err());
	}
}

#[test]
fn native_connected_selection_keeps_all_manager_profiles_outside_its_scope() {
	use super::super::super::hia_native_read_sources::connected as native;
	use super::super::super::hia_release_terminal_profile::{Capture, OperatorProfile, Profile};
	let expected = native::first_admission(None).unwrap();
	assert!(expected.is_some());
	for (profile, manager) in [
		(Profile::SameBootDevelopmentV1, false),
		(Profile::SameBootDevelopmentV2, false),
		(Profile::SameBootSystemManagerOwnedParentV1, true),
		(Profile::SameBootSystemManagerOwnedParentSudoNV1, true),
		(Profile::SameBootSystemManagerInstalledGatewayV1, true),
		(
			Profile::SameBootNativeReadSystemManagerOwnedParentSuccessSudoNV1,
			true,
		),
	] {
		// Selection-only data: this synthetic Capture is not a validated
		// terminal manifest and never enters owner admission or execution.
		let capture = Capture {
			selection: OperatorProfile {
				profile,
				manifest: "/synthetic-route-control/terminal.json".into(),
				manifest_sha256: "7".repeat(64),
			},
			manifest_json: "{}".into(),
		};
		let before = serde_json::to_value(&capture).unwrap();
		let result = native::first_admission(Some(&capture)).unwrap();
		assert_eq!(result, if manager { None } else { expected.clone() });
		assert_eq!(serde_json::to_value(&capture).unwrap(), before);
	}
}

#[test]
fn native_read_transport_refuses_incompressible_source_at_original_argument_bound() {
	use super::super::super::hia_native_read_sources as native;
	// Deterministic ASCII in one Python comment, solely for compression extent.
	let mut bytes = Vec::with_capacity(262144);
	bytes.extend_from_slice(b"# ");
	let mut state = 0x6d2b79f5_u32;
	while bytes.len() < 262143 {
		state ^= state << 13;
		state ^= state >> 17;
		state ^= state << 5;
		bytes.push(32 + (state % 95) as u8);
	}
	bytes.push(b'\n');
	let source = String::from_utf8(bytes).expect("complete ASCII source");
	assert_eq!(source.len(), 262144);
	assert!(source.is_ascii());
	let error = native::launch_transport(&source)
		.expect_err("incompressible native source must exceed the complete argument bound");
	assert!(
		error.to_string().contains("original single-argument bound"),
		"wrong rejection boundary: {error}"
	);
	let routed = super::super::launch_source_transport(
		super::super::ReleaseVersion::NativeReadV2,
		false,
		source.clone(),
	)
	.expect_err("selected native route must preserve the same argument bound");
	assert_eq!(routed.to_string(), error.to_string());
	let legacy = launch_transport(&source)
		.expect_err("the unchanged Legacy codec must retain its argument bound");
	assert!(
		legacy
			.to_string()
			.contains("original single-argument bound"),
		"wrong Legacy rejection boundary: {legacy}"
	);
}
