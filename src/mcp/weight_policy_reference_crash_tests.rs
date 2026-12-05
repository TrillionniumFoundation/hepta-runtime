// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Kill only an owned test child after its actual durable boundary; reconcile
//! through a fresh native process with the identical complete request.

use super::*;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, Stdio};

struct OwnedChild(Child);
impl Drop for OwnedChild {
	fn drop(&mut self) {
		if self.0.try_wait().ok().flatten().is_none() {
			let _ = self.0.kill();
			let _ = self.0.wait();
		}
	}
}

fn child(root: &Path, phase: Option<&str>, tag: &str) -> (OwnedChild, PathBuf, PathBuf) {
	let marker = root.join(format!("marker-{tag}"));
	let output = root.join(format!("output-{tag}.json"));
	let mut cmd = Command::new(std::env::current_exe().unwrap());
	cmd.args([
		"--ignored",
		"--exact",
		"mcp::weight_policy::reference_tests::crash::reference_crash_worker",
		"--nocapture",
	])
	.env("HEPTA_TEST_REFERENCE_CASE", root.join("case.json"))
	.env("HEPTA_TEST_REFERENCE_OUTPUT", &output)
	.env("HEPTA_TEST_JOURNAL_MARKER", &marker)
	.env_remove("HEPTA_TEST_JOURNAL_PHASE")
	.stdin(Stdio::null())
	.stdout(Stdio::null())
	.stderr(Stdio::null());
	if let Some(p) = phase {
		cmd.env("HEPTA_TEST_JOURNAL_PHASE", p);
	}
	(OwnedChild(cmd.spawn().unwrap()), marker, output)
}

fn wait(child: &mut OwnedChild, marker: &Path) {
	let end = Instant::now() + Duration::from_secs(25);
	while !marker.exists() {
		assert!(
			child.0.try_wait().unwrap().is_none(),
			"worker exited before actual boundary"
		);
		assert!(Instant::now() < end, "boundary deadline");
		std::thread::sleep(Duration::from_millis(5));
	}
}

fn finish(child: &mut OwnedChild, output: &Path) -> Value {
	let end = Instant::now() + Duration::from_secs(40);
	loop {
		if let Some(s) = child.0.try_wait().unwrap() {
			assert!(s.success(), "worker failed {s}");
			break;
		}
		assert!(Instant::now() < end, "reconciliation deadline");
		std::thread::sleep(Duration::from_millis(5));
	}
	serde_json::from_slice(&fs::read(output).unwrap()).unwrap()
}

#[test]
#[ignore = "owned subprocess invoked only by the crash qualification"]
fn reference_crash_worker() {
	let case: Value = serde_json::from_slice(
		&fs::read(std::env::var("HEPTA_TEST_REFERENCE_CASE").unwrap()).unwrap(),
	)
	.unwrap();
	let p: Params = serde_json::from_value(case["params"].clone()).unwrap();
	let rt = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.unwrap();
	let value = match rt.block_on(run(
		p,
		Path::new(case["root"].as_str().unwrap()),
		Path::new(case["state"].as_str().unwrap()),
	)) {
		Ok(v) => json!({"ok":true,"report":v}),
		Err(e) => json!({"ok":false,"error":format!("{e:#}")}),
	};
	fs::write(
		std::env::var("HEPTA_TEST_REFERENCE_OUTPUT").unwrap(),
		serde_json::to_vec(&value).unwrap(),
	)
	.unwrap();
}

#[test]
fn reference_real_sigkill_reconciles_five_boundaries_and_preserves_first_failure() {
	for phase in [
		"reference_after_intent",
		"reference_after_publication_before_candidate",
		"reference_after_candidate_before_restore",
		"reference_after_inverse_before_completion",
		"reference_after_completion",
	] {
		let temp = tempfile::tempdir().unwrap();
		let root = temp.path();
		let state = state(root);
		let p = fixture(root);
		let before = fs::read(&p.path).unwrap();
		fs::write(
			root.join("case.json"),
			serde_json::to_vec(&json!({"params":p,"root":root,"state":state})).unwrap(),
		)
		.unwrap();
		let (mut first, marker, _) = child(root, Some(phase), "first");
		wait(&mut first, &marker);
		first.0.kill().unwrap();
		assert_eq!(first.0.wait().unwrap().signal(), Some(libc::SIGKILL));
		let (mut second, _, output) = child(root, None, "second");
		let result = finish(&mut second, &output);
		assert_eq!(result["ok"], true, "{phase}: {result}");
		let r = &result["report"];
		assert_eq!(r["accepted"], false, "{phase}: {r}");
		assert_eq!(r["restored_original_bytes"], true, "{phase}: {r}");
		assert_eq!(r["current_durable_completion"], true, "{phase}: {r}");
		assert_eq!(
			r["explicit_same_request_reconcile"],
			phase != "reference_after_completion"
		);
		assert_eq!(
			r["completed_request_revalidated"],
			phase == "reference_after_completion"
		);
		assert_eq!(
			fs::read(r["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
			before
		);
		assert_eq!(fs::read(&p.path).unwrap(), before);
		let (mut third, _, output) = child(root, None, "third");
		let replay = finish(&mut third, &output);
		assert_eq!(
			replay["report"]["current_durable_completion"], true,
			"{replay}"
		);
		assert_eq!(
			replay["report"]["completion_sha256"],
			r["completion_sha256"]
		);
		assert_eq!(
			replay["report"]["first_failure_sha256"],
			r["first_failure_sha256"]
		);
	}
}

#[test]
fn reference_inverse_store_failure_is_not_marked_restored_and_is_recoverable() {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path();
	let state = state(root);
	let p = fixture(root);
	fs::write(
		root.join("case.json"),
		serde_json::to_vec(&json!({"params":p,"root":root,"state":state})).unwrap(),
	)
	.unwrap();
	let (mut first, marker, _) = child(
		root,
		Some("reference_after_candidate_before_restore"),
		"first",
	);
	wait(&mut first, &marker);
	first.0.kill().unwrap();
	assert_eq!(first.0.wait().unwrap().signal(), Some(libc::SIGKILL));
	// An independently visible, invalid test-owned store entry forces the real
	// artifact owner to fail closed. Never remove or modify a candidate artifact.
	let blocker = state
		.join("weight-artifacts-v1")
		.join(format!("wa1_{}", "0".repeat(64)));
	fs::create_dir(&blocker).unwrap();
	fs::set_permissions(&blocker, fs::Permissions::from_mode(0o700)).unwrap();
	let (mut second, _, output) = child(root, None, "blocked");
	let blocked = finish(&mut second, &output);
	assert_eq!(blocked["ok"], true, "{blocked}");
	assert_eq!(blocked["report"]["accepted"], false);
	assert_eq!(blocked["report"]["restored_original_bytes"], false);
	assert_eq!(blocked["report"]["current_durable_completion"], false);
	fs::remove_dir(&blocker).unwrap();
	let (mut third, _, output) = child(root, None, "recovery");
	let recovered = finish(&mut third, &output);
	assert_eq!(
		recovered["report"]["restored_original_bytes"], true,
		"{recovered}"
	);
	assert_eq!(recovered["report"]["accepted"], false);
	assert_eq!(recovered["report"]["current_durable_completion"], true);
	assert_eq!(
		blocked["report"]["first_failure_sha256"],
		recovered["report"]["first_failure_sha256"]
	);
}
