// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual fixed-byte owner transactions, negative proof controls and cancellation.

use super::*;
use crate::mcp::weight_artifact::reset::{fixed_baseline, BASELINE_SHA};
use crate::mcp::weight_tensor::ExactElementEdit;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;
use tokio::sync::Semaphore;

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct Case {
	pub(super) params: Params,
	pub(super) roots: Vec<PathBuf>,
	pub(super) state: PathBuf,
}

pub(super) fn mkdir(path: &Path) {
	fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

pub(super) fn private_write(path: &Path, bytes: &[u8]) {
	let mut file = fs::OpenOptions::new()
		.write(true)
		.create_new(true)
		.mode(0o600)
		.custom_flags(libc::O_NOFOLLOW)
		.open(path)
		.unwrap();
	file.write_all(bytes).unwrap();
	file.sync_all().unwrap();
}

pub(super) fn fixture() -> (tempfile::TempDir, Case) {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().canonicalize().unwrap();
	let state = root.join("state");
	mkdir(&state);
	let source = root.join("baseline.safetensors");
	private_write(&source, &fixed_baseline());
	let plan = include_str!("weight_reset/fixtures/plan.json").to_owned();
	let certificate = include_str!("weight_reset/fixtures/certificate.json").to_owned();
	let params = Params {
		patch: PatchTensorParams {
			path: source.to_string_lossy().into_owned(),
			expected_sha256: BASELINE_SHA.into(),
			tensor_name: "reset_r".into(),
			edits: vec![ExactElementEdit {
				index: 0,
				expected_hex: "0000003f".into(),
				replacement_hex: "3767bd3f".into(),
			}],
		},
		proof: ProofInput {
			profile: super::super::PROFILE.into(),
			expected_guard_implementation_sha256: identity::source_identity()
				["checker_source_sha256"]
				.as_str()
				.unwrap()
				.into(),
			expected_plan_sha256: identity::hash(plan.as_bytes()),
			plan_json: plan,
			expected_certificate_sha256: identity::hash(certificate.as_bytes()),
			certificate_json: certificate,
			source_files: vec![
				SourceContent {
					path: "generate.py".into(),
					utf8_contents: include_str!("weight_reset/fixtures/generate.py.txt").into(),
				},
				SourceContent {
					path: "THEOREM.md".into(),
					utf8_contents: include_str!("weight_reset/fixtures/theorem.md.txt").into(),
				},
			],
		},
		expected_implementation_sha256: source_identity()["implementation_sha256"]
			.as_str()
			.unwrap()
			.into(),
	};
	let case = Case {
		params,
		roots: vec![root.clone()],
		state,
	};
	private_write(&root.join("case.json"), &serde_json::to_vec(&case).unwrap());
	(temp, case)
}

pub(super) async fn run(case: &Case) -> Result<Value> {
	let text = run_owned(
		case.params.clone(),
		case.roots.clone(),
		case.state.clone(),
		Arc::new(Semaphore::new(1)),
		(),
	)
	.await?;
	Ok(serde_json::from_str(&text)?)
}

pub(super) fn entries(case: &Case) -> Vec<PathBuf> {
	let root = case.state.join("weight-guard-journal-v1");
	if !root.exists() {
		return Vec::new();
	}
	fs::read_dir(root)
		.unwrap()
		.map(|e| e.unwrap().path())
		.filter(|p| {
			p.file_name()
				.unwrap()
				.to_string_lossy()
				.starts_with("wgj1_")
		})
		.collect()
}

pub(super) fn artifact_count(case: &Case) -> usize {
	let root = case.state.join("weight-artifacts-v1");
	if !root.exists() {
		return 0;
	}
	fs::read_dir(root)
		.unwrap()
		.filter(|e| {
			e.as_ref()
				.unwrap()
				.file_name()
				.to_string_lossy()
				.starts_with("wa1_")
		})
		.count()
}

fn assert_restored(case: &Case, value: &Value) {
	assert_eq!(value["current_durable_completion"], true, "{value}");
	assert_eq!(value["result"]["restored_original_bytes"], true, "{value}");
	assert_eq!(value["result"]["restoration"]["sha256"], BASELINE_SHA);
	assert_eq!(
		fs::read(
			value["result"]["restoration"]["artifact_path"]
				.as_str()
				.unwrap()
		)
		.unwrap(),
		fixed_baseline()
	);
	assert_eq!(fs::read(&case.params.patch.path).unwrap(), fixed_baseline());
	assert_eq!(artifact_count(case), 2);
	assert_eq!(value["active_model_modified"], false);
	assert_eq!(value["production_eligible"], false);
	assert_eq!(value["incumbent_adoption"], false);
}

#[tokio::test]
async fn single_call_proves_published_bytes_restores_and_reauthenticates_completion() {
	let (_temp, case) = fixture();
	let first = run(&case).await.unwrap();
	assert_eq!(first["accepted"], true, "{first}");
	assert_restored(&case, &first);
	assert_eq!(
		first["result"]["proof"]["owner"]["candidate_f32_le_hex"],
		"3767bd3f"
	);
	assert_eq!(first["result"]["proof"]["proof"]["leaf_count"], 108);
	let directory = entries(&case).pop().unwrap();
	for name in ["intent.json", "candidate.json", "completion.json"] {
		assert_eq!(
			fs::metadata(directory.join(name))
				.unwrap()
				.permissions()
				.mode() & 0o777,
			0o600
		);
	}
	let prior = fs::read(directory.join("completion.json")).unwrap();
	let again = run(&case).await.unwrap();
	assert_eq!(again["accepted"], true, "{again}");
	assert_eq!(again["completed_request_revalidated"], true);
	assert_eq!(first["result"], again["result"]);
	assert_eq!(prior, fs::read(directory.join("completion.json")).unwrap());
	assert_restored(&case, &again);
}

#[tokio::test]
async fn wrong_actual_word_and_rebound_invalid_proofs_are_compensated_in_the_same_call() {
	for failure in ["word", "gap", "coverage", "law"] {
		let (_temp, mut case) = fixture();
		if failure == "word" {
			case.params.patch.edits[0].replacement_hex = "00004040".into();
		} else {
			let mut cert: Value =
				serde_json::from_str(&case.params.proof.certificate_json).unwrap();
			match failure {
				"gap" => cert["global_gap_upper"] = json!(["0", "1"]),
				"coverage" => cert["leaves"][1]["left"] = cert["leaves"][0]["left"].clone(),
				"law" => cert["contract"]["edit_fee"] = json!(["0", "1"]),
				_ => unreachable!(),
			}
			case.params.proof.certificate_json = cert.to_string();
			case.params.proof.expected_certificate_sha256 =
				identity::hash(case.params.proof.certificate_json.as_bytes());
		}
		let value = run(&case).await.unwrap();
		assert_eq!(value["accepted"], false, "{failure}: {value}");
		assert_eq!(value["result"]["outcome"], "rejected_and_restored");
		assert_eq!(value["result"]["proof_verified"], false);
		let expected_error = match failure {
			"word" => "certificate parameter differs",
			"gap" => "global gap upper differs",
			"coverage" => "partition has a gap",
			"law" => "altered physical",
			_ => unreachable!(),
		};
		assert!(
			value["result"]["proof_error"]
				.as_str()
				.unwrap()
				.contains(expected_error),
			"{value}"
		);
		assert_restored(&case, &value);
		assert_eq!(value["this_failure_durably_retained"], true);
		let first_failure = fs::read(entries(&case)[0].join("first_failure.json")).unwrap();
		let again = run(&case).await.unwrap();
		assert_eq!(again["accepted"], false);
		assert_eq!(again["current_durable_completion"], true, "{again}");
		assert_eq!(
			first_failure,
			fs::read(entries(&case)[0].join("first_failure.json")).unwrap()
		);
	}
}

#[tokio::test]
async fn scope_identity_and_bounded_request_fail_before_journal_or_publication() {
	for failure in [
		"profile",
		"guard_identity",
		"roundtrip_identity",
		"baseline",
		"multiple",
		"oversize",
	] {
		let (_temp, mut case) = fixture();
		match failure {
			"profile" => case.params.proof.profile.push_str(".market"),
			"guard_identity" => {
				case.params.proof.expected_guard_implementation_sha256 =
					identity::STANDALONE_V2.into()
			}
			"roundtrip_identity" => case.params.expected_implementation_sha256 = "0".repeat(64),
			"baseline" => case.params.patch.expected_sha256 = "0".repeat(64),
			"multiple" => case
				.params
				.patch
				.edits
				.push(case.params.patch.edits[0].clone()),
			"oversize" => case.params.proof.certificate_json = "x".repeat(256 * 1024 + 1),
			_ => unreachable!(),
		}
		assert!(run(&case).await.is_err(), "{failure}");
		assert!(entries(&case).is_empty(), "{failure}");
		assert_eq!(artifact_count(&case), 0);
	}
	let (_temp, case) = fixture();
	let mut bad = serde_json::to_value(case.params).unwrap();
	bad["proof"]["candidate_f32_le_hex"] = json!("3767bd3f");
	assert!(serde_json::from_value::<Params>(bad).is_err());
}

#[tokio::test]
async fn completed_request_never_recreates_missing_outputs_or_trusts_changed_artifacts() {
	for failure in [
		"missing_candidate",
		"missing_inverse",
		"corrupt_candidate",
		"corrupt_manifest",
		"missing_candidate_record",
	] {
		let (_temp, case) = fixture();
		let first = run(&case).await.unwrap();
		assert_eq!(first["accepted"], true);
		let candidate = PathBuf::from(
			first["result"]["candidate"]["artifact_path"]
				.as_str()
				.unwrap(),
		);
		let inverse = PathBuf::from(
			first["result"]["restoration"]["artifact_path"]
				.as_str()
				.unwrap(),
		);
		let directory = entries(&case).pop().unwrap();
		let saved = fs::read(directory.join("completion.json")).unwrap();
		match failure {
			"missing_candidate" => fs::remove_dir_all(candidate.parent().unwrap()).unwrap(),
			"missing_inverse" => fs::remove_dir_all(inverse.parent().unwrap()).unwrap(),
			"corrupt_candidate" => {
				let mut bytes = fs::read(&candidate).unwrap();
				bytes[75] ^= 1;
				fs::write(&candidate, bytes).unwrap();
			}
			"corrupt_manifest" => {
				fs::write(candidate.parent().unwrap().join("manifest.json"), b"{}").unwrap()
			}
			"missing_candidate_record" => {
				fs::remove_file(directory.join("candidate.json")).unwrap()
			}
			_ => unreachable!(),
		}
		let count = artifact_count(&case);
		let value = run(&case).await.unwrap();
		assert_eq!(value["accepted"], false, "{failure}: {value}");
		assert_eq!(value["current_durable_completion"], false, "{value}");
		assert_eq!(
			artifact_count(&case),
			count,
			"completed missing output must not be recreated"
		);
		assert_eq!(saved, fs::read(directory.join("completion.json")).unwrap());
		assert_eq!(fs::read(&case.params.patch.path).unwrap(), fixed_baseline());
	}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[serial_test::serial]
async fn caller_cancel_keeps_real_fence_and_single_worker_until_inverse_and_completion() {
	use std::os::fd::AsRawFd;
	let (temp, case) = fixture();
	let authority = case.roots[0].join("authority");
	mkdir(&authority);
	let lock = authority.join(".owner.lock");
	private_write(&lock, b"");
	private_write(&authority.join(".owner.json"), &serde_json::to_vec(&json!({
		"schema":"hepta-effect-owner-fence-v1", "owner":"v4", "phase":"admitting", "epoch":7, "state_root":case.state,
	})).unwrap());
	let admission = crate::mcp::runtime::effect_owner_fence::test_admission_from_root(
		&authority,
		"v4",
		&case.state,
	)
	.unwrap();
	let takeover = fs::OpenOptions::new()
		.read(true)
		.write(true)
		.open(&lock)
		.unwrap();
	let marker = temp.path().join("before-inverse");
	let release = temp.path().join("release");
	std::env::set_var(
		"HEPTA_TEST_JOURNAL_PHASE",
		"reset_after_candidate_before_restore",
	);
	std::env::set_var("HEPTA_TEST_JOURNAL_MARKER", &marker);
	std::env::set_var("HEPTA_TEST_JOURNAL_RELEASE", &release);
	let workers = Arc::new(Semaphore::new(1));
	let caller = tokio::spawn(run_owned(
		case.params.clone(),
		case.roots.clone(),
		case.state.clone(),
		workers.clone(),
		admission,
	));
	let end = Instant::now() + Duration::from_secs(15);
	while !tokio::fs::try_exists(&marker).await.unwrap() {
		assert!(
			!caller.is_finished(),
			"native owner ended before the actual compensation boundary"
		);
		assert!(Instant::now() < end);
		tokio::time::sleep(Duration::from_millis(5)).await;
	}
	assert_eq!(artifact_count(&case), 1);
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	assert_eq!(workers.available_permits(), 0);
	let denied = run_owned(
		case.params.clone(),
		case.roots.clone(),
		case.state.clone(),
		workers.clone(),
		(),
	)
	.await
	.unwrap_err();
	assert!(denied.to_string().contains("busy"));
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		-1
	);
	assert_eq!(
		std::io::Error::last_os_error().kind(),
		std::io::ErrorKind::WouldBlock
	);
	tokio::fs::write(&release, b"continue").await.unwrap();
	let permit = tokio::time::timeout(Duration::from_secs(15), workers.clone().acquire_owned())
		.await
		.unwrap()
		.unwrap();
	let end = Instant::now() + Duration::from_secs(5);
	loop {
		if unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
			break;
		}
		assert!(Instant::now() < end);
		tokio::time::sleep(Duration::from_millis(2)).await;
	}
	assert_eq!(
		unsafe { libc::flock(takeover.as_raw_fd(), libc::LOCK_UN) },
		0
	);
	drop(permit);
	for name in [
		"HEPTA_TEST_JOURNAL_PHASE",
		"HEPTA_TEST_JOURNAL_MARKER",
		"HEPTA_TEST_JOURNAL_RELEASE",
	] {
		std::env::remove_var(name);
	}
	let completion: Value =
		serde_json::from_slice(&fs::read(entries(&case)[0].join("completion.json")).unwrap())
			.unwrap();
	assert_eq!(completion["semantic_result"]["accepted"], true);
	assert_eq!(artifact_count(&case), 2);
	let again = run(&case).await.unwrap();
	assert_eq!(again["accepted"], true, "{again}");
	assert_restored(&case, &again);
}
