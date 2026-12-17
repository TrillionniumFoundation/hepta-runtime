// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! A real pathname replacement after the retained owner bytes were read.

use super::super::*;
use super::{admission, directory};
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const CHILD: &str = "HEPTA_OWNER_PIN_TEST_CHILD";

fn run_child(test: &str, mode: &str) {
	let module = module_path!().split_once("::").unwrap().1;
	let mut child = Command::new(std::env::current_exe().unwrap())
		.args([
			format!("{module}::{test}"),
			"--exact".to_owned(),
			"--nocapture".to_owned(),
			"--test-threads=1".to_owned(),
		])
		.env(CHILD, mode)
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	let deadline = Instant::now() + Duration::from_secs(10);
	let mut timed_out = false;
	loop {
		if child.try_wait().unwrap().is_some() {
			break;
		}
		if Instant::now() >= deadline {
			timed_out = true;
			child.kill().unwrap();
			break;
		}
		std::thread::sleep(Duration::from_millis(10));
	}
	let output = child.wait_with_output().unwrap();
	assert!(
		!timed_out && output.status.success(),
		"owner pin replacement mode={mode}, timed_out={timed_out}\n{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr),
	);
}

#[test]
fn hia_owner_pin_refuses_concurrent_path_replacements_without_blocking_or_rebinding() {
	const TEST: &str =
		"hia_owner_pin_refuses_concurrent_path_replacements_without_blocking_or_rebinding";
	let Ok(mode) = std::env::var(CHILD) else {
		for mode in ["fifo", "regular", "directory", "symlink", "missing"] {
			run_child(TEST, mode);
		}
		return;
	};
	assert!(matches!(
		mode.as_str(),
		"fifo" | "regular" | "directory" | "symlink" | "missing"
	));
	let root = directory();
	let (_, admitted) = admission(root.path(), "original owner pin bytes");
	admitted.persist_first_owner("original-pin-job").unwrap();
	let original_owner = admitted.frozen("original-pin-job").unwrap();
	let original_path = root
		.path()
		.join(OWNER_DIRECTORY)
		.join(format!("{}.json", original_owner.owner_key));
	let retained_path = original_path.with_extension("retained");
	let original_bytes = std::fs::read(&original_path).unwrap();
	let before = std::fs::metadata(&original_path).unwrap();
	let before_identity = (before.dev(), before.ino());
	let (original_observation, digest) = admitted.lock.read_captured_inner().unwrap().unwrap();
	assert_eq!(original_observation.job_id, "original-pin-job");
	assert_eq!(digest, sha256(&original_bytes));

	let (start_send, start_receive) = mpsc::channel();
	let (replaced_send, replaced_receive) = mpsc::channel();
	let changed_path = original_path.clone();
	let saved_path = retained_path.clone();
	let replacement_bytes = original_bytes.clone();
	let replacement_mode = mode.clone();
	let writer = std::thread::spawn(move || {
		start_receive.recv_timeout(Duration::from_secs(5)).unwrap();
		std::fs::rename(&changed_path, &saved_path).unwrap();
		match replacement_mode.as_str() {
			"fifo" => {
				let name = CString::new(changed_path.as_os_str().as_bytes()).unwrap();
				assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
			}
			"regular" => {
				let mut file = std::fs::OpenOptions::new()
					.write(true)
					.create_new(true)
					.mode(0o600)
					.open(&changed_path)
					.unwrap();
				file.write_all(&replacement_bytes).unwrap();
				file.sync_all().unwrap();
			}
			"directory" => std::fs::create_dir(&changed_path).unwrap(),
			"symlink" => symlink(&saved_path, &changed_path).unwrap(),
			"missing" => {}
			_ => unreachable!(),
		}
		replaced_send.send(()).unwrap();
	});
	// The writer cannot replace the name until the production reader has
	// finished its complete read and metadata checks. It then changes the
	// actual filesystem entry before that same reader reopens its pin.
	let error = admitted
		.lock
		.read_captured_with(|| {
			start_send.send(())?;
			replaced_receive.recv_timeout(Duration::from_secs(5))?;
			Ok(())
		})
		.unwrap_err();
	writer.join().unwrap();
	match mode.as_str() {
		"fifo" | "directory" => {
			assert!(error
				.to_string()
				.contains("not an ordinary owner-private object"));
		}
		"regular" => assert!(error.to_string().contains("binding pathname changed")),
		"symlink" | "missing" => {
			assert!(error.downcast_ref::<std::io::Error>().is_some());
		}
		_ => unreachable!(),
	}
	assert_eq!(std::fs::read(&retained_path).unwrap(), original_bytes);
	let retained = std::fs::metadata(&retained_path).unwrap();
	assert_eq!((retained.dev(), retained.ino()), before_identity);
	assert!(!root.path().join("jobs").exists());
	assert!(!original_path.with_extension("lease.json").exists());

	// Restore this fixture's original inode, then re-observe the same owner
	// and proof. A refusal does not authorize a new publication or job.
	match mode.as_str() {
		"directory" => std::fs::remove_dir(&original_path).unwrap(),
		"missing" => {}
		_ => std::fs::remove_file(&original_path).unwrap(),
	}
	std::fs::rename(&retained_path, &original_path).unwrap();
	let observed = admitted.lock.read_inner().unwrap().unwrap();
	assert_eq!(observed.owner_key, original_owner.owner_key);
	assert_eq!(observed.job_id, "original-pin-job");
	assert_eq!(
		admitted.lock.retained_sha256(&original_owner).unwrap(),
		sha256(&original_bytes),
	);
	assert!(admitted.persist_first_owner("replacement-pin-job").is_err());
	assert_eq!(std::fs::read(&original_path).unwrap(), original_bytes);
	assert!(!root.path().join("jobs").exists());
}
