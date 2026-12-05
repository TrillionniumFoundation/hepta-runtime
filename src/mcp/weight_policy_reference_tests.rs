// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Fixed-reference admission, durable completion and actual crash recovery controls.

use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

const PACKET: &str =
	include_str!("../../qualification/fit53-fixed-reference-20261204/ENVIRONMENT_REFERENCE.json");

fn fixture(root: &Path) -> Params {
	let (mut original, _, mut public) = super::tests::model_and_public();
	original["core"]["tables"][0]["dt"] = json!(0.5);
	public["duration"] = json!(vec![0.5; 6]);
	let mut candidate = original.clone();
	// A real changed F64 word with identical forward/policy behavior. This is
	// deliberately a strict-gain negative, not a fabricated quality improvement.
	candidate["network"]["w1"][0][0] = json!(0.125);
	let mut p = super::tests::params(root, original, candidate, public);
	p.profile = weight_semantic::core::policy_reference::PROFILE.into();
	p.environment_reference = Some(ReferenceInput {
		packet_json: PACKET.into(),
		expected_packet_sha256: weight_semantic::core::policy_reference::PACKET_SHA256.into(),
	});
	p
}

fn state(root: &Path) -> PathBuf {
	let p = root.join("state");
	fs::create_dir(&p).unwrap();
	fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
	p
}

async fn run(p: Params, root: &Path, state: &Path) -> Result<Value> {
	run_with_roots(p, &[root.to_owned()], state).await
}

#[tokio::test]
async fn reference_packet_and_profile_fail_before_any_candidate_effect() {
	let temp = tempfile::tempdir().unwrap();
	let state = state(temp.path());
	let original = fixture(temp.path());
	let mut bad = original.clone();
	bad.environment_reference
		.as_mut()
		.unwrap()
		.packet_json
		.push(' ');
	let r = bad.environment_reference.as_mut().unwrap();
	r.expected_packet_sha256 = sha(r.packet_json.as_bytes());
	assert!(run(bad, temp.path(), &state)
		.await
		.unwrap_err()
		.to_string()
		.contains("source-pinned"));
	let mut bad = original.clone();
	bad.environment_reference
		.as_mut()
		.unwrap()
		.expected_packet_sha256 = "0".repeat(64);
	assert!(run(bad, temp.path(), &state).await.is_err());
	let mut bad = original.clone();
	bad.environment_reference = None;
	assert!(run(bad, temp.path(), &state).await.is_err());
	let mut bad = original;
	bad.profile = policy::NORMALIZED_PROFILE.into();
	assert!(run(bad, temp.path(), &state)
		.await
		.unwrap_err()
		.to_string()
		.contains("forbid"));
	assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
}

#[tokio::test]
async fn reference_negative_is_native_restored_and_completion_revalidated_exactly() {
	let temp = tempfile::tempdir().unwrap();
	let state = state(temp.path());
	let p = fixture(temp.path());
	let original = fs::read(&p.path).unwrap();
	let first = run(p.clone(), temp.path(), &state).await.unwrap();
	assert_eq!(first["accepted"], false, "{first}");
	assert_eq!(first["quality"]["all_state_gross_noninferiority"], true);
	assert_eq!(first["quality"]["verdict"], "NO_STRICT_VALUE_GAIN");
	assert_eq!(first["restored_original_bytes"], true, "{first}");
	assert_eq!(first["current_durable_completion"], true);
	assert_eq!(first["completed_request_revalidated"], false);
	let second = run(p.clone(), temp.path(), &state).await.unwrap();
	assert_eq!(second["completed_request_revalidated"], true, "{second}");
	assert_eq!(second["current_durable_completion"], true, "{second}");
	assert_eq!(first["completion_sha256"], second["completion_sha256"]);
	assert_eq!(first["semantic_sha256"], second["semantic_sha256"]);
	assert_eq!(
		first["first_failure_sha256"],
		second["first_failure_sha256"]
	);
	assert_eq!(
		fs::read(first["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	assert_eq!(fs::read(&p.path).unwrap(), original);
	let intent: Value = serde_json::from_slice(
		&fs::read(
			state
				.join("weight-guard-journal-v1")
				.join(first["journal_id"].as_str().unwrap())
				.join("intent.json"),
		)
		.unwrap(),
	)
	.unwrap();
	assert_eq!(
		intent["request_sha256"],
		sha(&serde_json::to_vec(&p).unwrap())
	);
	assert_eq!(
		intent["original_complete_checkpoint_sha256"],
		p.expected_checkpoint_sha256
	);
	assert_eq!(
		intent["environment_reference_sha256"],
		weight_semantic::core::policy_reference::PACKET_SHA256
	);
}

#[tokio::test]
async fn completed_missing_inverse_is_refused_without_republication() {
	let temp = tempfile::tempdir().unwrap();
	let state = state(temp.path());
	let p = fixture(temp.path());
	let first = run(p.clone(), temp.path(), &state).await.unwrap();
	let inverse = PathBuf::from(first["restoration"]["artifact_path"].as_str().unwrap());
	fs::remove_dir_all(inverse.parent().unwrap()).unwrap();
	let second = run(p, temp.path(), &state).await.unwrap();
	assert_eq!(second["accepted"], false);
	assert_eq!(second["restored_original_bytes"], false);
	assert_eq!(second["phase"], "completed_inverse_missing");
	assert!(!inverse.exists());
}

#[tokio::test]
async fn candidate_manifest_or_parameter_tamper_never_reuses_completion() {
	for manifest in [false, true] {
		let temp = tempfile::tempdir().unwrap();
		let state = state(temp.path());
		let p = fixture(temp.path());
		let first = run(p.clone(), temp.path(), &state).await.unwrap();
		let path = PathBuf::from(
			first["candidate"][if manifest {
				"manifest_path"
			} else {
				"artifact_path"
			}]
			.as_str()
			.unwrap(),
		);
		let mut bytes = fs::read(&path).unwrap();
		if manifest {
			bytes[0] = b'[';
		} else {
			let n = bytes.len();
			bytes[n - 1] ^= 1;
		}
		fs::write(&path, bytes).unwrap();
		let second = run(p, temp.path(), &state).await.unwrap();
		assert_eq!(second["accepted"], false);
		assert_eq!(second["current_durable_completion"], false);
		assert_eq!(second["phase"], "candidate_authentication");
	}
}

#[tokio::test]
async fn changed_complete_checkpoint_cannot_reuse_network_only_identity() {
	let temp = tempfile::tempdir().unwrap();
	let state = state(temp.path());
	let p = fixture(temp.path());
	let first = run(p.clone(), temp.path(), &state).await.unwrap();
	let mut original: Value = serde_json::from_str(&p.checkpoint_json).unwrap();
	let mut candidate: Value = serde_json::from_str(&p.candidate_checkpoint_json).unwrap();
	// This raw metadata is numerically inert in this fixed checkpoint executor.
	// Even so, the complete JSON is an identity input, never silently discarded.
	original["core"]["raw"] = json!([0.125]);
	candidate["core"]["raw"] = json!([0.125]);
	let public = serde_json::from_str(&p.worlds[0].public_json).unwrap();
	let mut other = super::tests::params(temp.path(), original, candidate, public);
	other.profile = p.profile;
	other.environment_reference = p.environment_reference;
	let second = run(other, temp.path(), &state).await.unwrap();
	assert_eq!(second["restored_original_bytes"], true, "{second}");
	assert_ne!(first["journal_id"], second["journal_id"]);
	assert_ne!(
		first["candidate"]["artifact_id"],
		second["candidate"]["artifact_id"]
	);
}

#[path = "weight_policy_reference_crash_tests.rs"]
mod crash;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn cancelled_caller_keeps_real_fence_and_shared_worker_through_inverse() {
	use std::os::fd::AsRawFd;
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path();
	let state = state(root);
	let p = fixture(root);
	let authority = root.join("authority");
	fs::create_dir(&authority).unwrap();
	fs::set_permissions(&authority, fs::Permissions::from_mode(0o700)).unwrap();
	let lock = authority.join(".owner.lock");
	fs::write(&lock, []).unwrap();
	fs::set_permissions(&lock, fs::Permissions::from_mode(0o600)).unwrap();
	let owner = authority.join(".owner.json");
	fs::write(&owner,serde_json::to_vec(&json!({"schema":"hepta-effect-owner-fence-v1","owner":"v4","phase":"admitting","epoch":7,"state_root":state})).unwrap()).unwrap();
	fs::set_permissions(&owner, fs::Permissions::from_mode(0o600)).unwrap();
	let admission =
		runtime::effect_owner_fence::test_admission_from_root(&authority, "v4", &state).unwrap();
	let takeover = fs::OpenOptions::new()
		.read(true)
		.write(true)
		.open(&lock)
		.unwrap();
	let marker = root.join("marker");
	let release = root.join("release");
	std::env::set_var(
		"HEPTA_TEST_JOURNAL_PHASE",
		"reference_after_candidate_before_restore",
	);
	std::env::set_var("HEPTA_TEST_JOURNAL_MARKER", &marker);
	std::env::set_var("HEPTA_TEST_JOURNAL_RELEASE", &release);
	let worker = weight_semantic::acquire_shared_worker().unwrap();
	let caller = tokio::spawn(run_retained(
		p.clone(),
		vec![root.to_owned()],
		state.clone(),
		worker,
		Some(admission),
	));
	let end = Instant::now() + Duration::from_secs(15);
	while !tokio::fs::try_exists(&marker).await.unwrap() {
		assert!(
			!caller.is_finished(),
			"owner stopped before compensation boundary"
		);
		assert!(Instant::now() < end);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	assert!(weight_semantic::acquire_shared_worker().is_err());
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		-1
	);
	assert_eq!(
		std::io::Error::last_os_error().kind(),
		std::io::ErrorKind::WouldBlock
	);
	tokio::fs::write(&release, b"resume").await.unwrap();
	let end = Instant::now() + Duration::from_secs(15);
	let permit = loop {
		if let Ok(permit) = weight_semantic::acquire_shared_worker() {
			break permit;
		}
		assert!(Instant::now() < end);
		tokio::time::sleep(Duration::from_millis(5)).await;
	};
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_UN) },
		0
	);
	drop(permit);
	for key in [
		"HEPTA_TEST_JOURNAL_PHASE",
		"HEPTA_TEST_JOURNAL_MARKER",
		"HEPTA_TEST_JOURNAL_RELEASE",
	] {
		std::env::remove_var(key);
	}
	let entries = fs::read_dir(state.join("weight-guard-journal-v1"))
		.unwrap()
		.map(|x| x.unwrap().path())
		.collect::<Vec<_>>();
	assert_eq!(entries.len(), 1);
	let completion: Value =
		serde_json::from_slice(&fs::read(entries[0].join("completion.json")).unwrap()).unwrap();
	assert_eq!(
		completion["semantic_result"]["restored_original_bytes"],
		true
	);
	let again = run(p, temp.path(), &state).await.unwrap();
	assert_eq!(again["current_durable_completion"], true);
	assert_eq!(again["restored_original_bytes"], true);
}

#[tokio::test]
async fn cost_only_ndu_uses_distinct_profile_journal_and_complete_native_inverse() {
	let temp = tempfile::tempdir().unwrap();
	let state = state(temp.path());
	let mut p = fixture(temp.path());
	let linear = run(p.clone(), temp.path(), &state).await.unwrap();
	p.profile = policy::NDU_PROFILE.into();
	let ndu = run(p.clone(), temp.path(), &state).await.unwrap();
	assert_ne!(linear["journal_id"], ndu["journal_id"]);
	assert_eq!(ndu["accepted"], false, "{ndu}");
	assert_eq!(ndu["quality"]["profile"], policy::NDU_PROFILE);
	assert_eq!(ndu["quality"]["verdict"], "NO_STRICT_NDU_GAIN");
	assert_eq!(ndu["restored_original_bytes"], true, "{ndu}");
	assert_eq!(ndu["current_durable_completion"], true);
	assert_eq!(ndu["quality"]["objective"]["general_production_ndu"], false);
	let replay = run(p, temp.path(), &state).await.unwrap();
	assert_eq!(replay["completion_sha256"], ndu["completion_sha256"]);
	assert_eq!(replay["quality"], ndu["quality"]);
}

#[tokio::test]
async fn all_cost_ndu_uses_its_own_journal_and_preserves_full_native_inverse() {
	let temp = tempfile::tempdir().unwrap();
	let state = state(temp.path());
	let mut p = fixture(temp.path());
	p.profile = policy::NDU_PROFILE.into();
	let finite = run(p.clone(), temp.path(), &state).await.unwrap();
	p.profile = policy::ALL_COST_NDU_PROFILE.into();
	let all = run(p.clone(), temp.path(), &state).await.unwrap();
	assert_ne!(finite["journal_id"], all["journal_id"]);
	assert_eq!(all["quality"]["profile"], policy::ALL_COST_NDU_PROFILE);
	assert_eq!(all["accepted"], false, "{all}");
	assert_eq!(all["restored_original_bytes"], true, "{all}");
	assert_eq!(all["current_durable_completion"], true);
	assert_eq!(all["quality"]["strict_gain_at_every_cost_claimed"], false);
	let replay = run(p.clone(), temp.path(), &state).await.unwrap();
	assert_eq!(replay["completion_sha256"], all["completion_sha256"]);
	assert_eq!(replay["quality"], all["quality"]);
	p.environment_reference = None;
	assert!(prepare(&p).is_err());
}
