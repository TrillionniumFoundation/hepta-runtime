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
