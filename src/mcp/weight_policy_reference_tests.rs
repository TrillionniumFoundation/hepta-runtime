// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Actual owner-byte edits, recovery refusal, independent-law binding and inverse controls.

use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;

const PACKET: &str =
	include_str!("../../qualification/fit53-fixed-reference-20261204/ENVIRONMENT_REFERENCE.json");

pub(super) fn fixture(root: &Path) -> Params {
	let packet: Value = serde_json::from_str(PACKET).unwrap();
	let (mut original, _, mut public) = super::tests::model_and_public();
	original["core"]["tables"] = packet["tables"].clone();
	original["confusion"] = packet["confusion"].clone();
	original["coordinates"] = packet["coordinates"].clone();
	original["network"]["w1"][0][83] = json!(2.);
	original["network"]["b1"][0] = json!(-1.);
	original["network"]["w2"][3][0] = json!(-1.);
	let mut candidate = original.clone();
	candidate["network"]["w2"][3][0] = json!(1.);
	public["duration"] = json!(vec![0.25; 6]);
	public["drive"] = json!(vec![1; 6]);
	let mut request = super::tests::params(root, original, candidate, public);
	request.profile = weight_semantic::core::policy_reference::PROFILE.into();
	request.environment_reference = Some(ReferenceInput {
		packet_json: PACKET.into(),
		expected_packet_sha256: weight_semantic::core::policy_reference::PACKET_SHA256.into(),
	});
	request
}

pub(super) fn state(root: &Path) -> PathBuf {
	let path = root.join("state");
	fs::create_dir(&path).unwrap();
	fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
	path
}

async fn execute(request: Params, root: &Path, state: &Path) -> Result<Value> {
	run_with_roots(request, &[root.to_path_buf()], state).await
}

pub(super) fn entry(state: &Path) -> PathBuf {
	fs::read_dir(state.join("weight-guard-journal-v1"))
		.unwrap()
		.map(|p| p.unwrap().path())
		.find(|p| {
			p.file_name()
				.unwrap()
				.to_string_lossy()
				.starts_with("wgj1_")
		})
		.unwrap()
}

pub(super) fn check_restored(request: &Params, result: &Value) {
	assert_eq!(result["current_durable_completion"], true, "{result}");
	assert_eq!(result["restored_original_bytes"], true, "{result}");
	assert_eq!(result["source_revalidated"], true);
	assert_eq!(result["production_eligible"], false);
	assert_eq!(result["active_model_modified"], false);
	let original = fs::read(&request.path).unwrap();
	assert_eq!(sha(&original), request.expected_sha256);
	assert_eq!(
		fs::read(result["restoration"]["artifact_path"].as_str().unwrap()).unwrap(),
		original
	);
	assert_eq!(result["quality"]["environment_changed_by_candidate"], false);
	assert_eq!(
		result["quality"]["environment_reference_sha256"],
		weight_semantic::core::policy_reference::PACKET_SHA256
	);
}

#[tokio::test]
async fn reference_owner_roundtrip_revalidates_actual_candidate_inverse_and_same_request() {
	let root = tempfile::tempdir().unwrap();
	let state = state(root.path());
	let mut request = fixture(root.path());
	// Exact JSON whitespace belongs to the source identity. Grow this legitimate
	// request past the unchanged shared journal quota, then bind the exact bytes
	// in the container metadata as production admission requires.
	let size = serde_json::to_vec(&request).unwrap().len();
	if size <= 1024 * 1024 {
		request
			.checkpoint_json
			.push_str(&" ".repeat(1024 * 1024 + 16 - size));
	}
	request.expected_checkpoint_sha256 = sha(request.checkpoint_json.as_bytes());
	let bytes = fs::read(&request.path).unwrap();
	let offset = 8 + u64::from_le_bytes(bytes[..8].try_into().unwrap()) as usize;
	let mut header: Value = serde_json::from_slice(&bytes[8..offset]).unwrap();
	header["__metadata__"]["original_checkpoint_json"] = json!(request.checkpoint_json);
	header["__metadata__"]["original_checkpoint_sha256"] =
		json!(request.expected_checkpoint_sha256);
	let mut header = serde_json::to_vec(&header).unwrap();
	while !header.len().is_multiple_of(8) {
		header.push(b' ');
	}
	let mut replacement = (header.len() as u64).to_le_bytes().to_vec();
	replacement.extend(header);
	replacement.extend_from_slice(&bytes[offset..]);
	request.expected_sha256 = sha(&replacement);
	fs::write(&request.path, replacement).unwrap();
	let first = execute(request.clone(), root.path(), &state).await.unwrap();
	check_restored(&request, &first);
	assert_eq!(first["accepted"], true, "{first}");
	let directory = entry(&state);
	let prior = fs::read(directory.join("completion.json")).unwrap();
	let intent = fs::read(directory.join("intent.json")).unwrap();
	assert!(intent.len() < 65536);
	let intent: Value = serde_json::from_slice(&intent).unwrap();
	assert_eq!(
		intent["canonical_request_sha256"],
		sha(&serde_json::to_vec(&request).unwrap())
	);
	assert!(intent["canonical_request_bytes"].as_u64().unwrap() > 1024 * 1024);
	assert_eq!(intent["full_request_retained_in_journal"], false);
	let again = execute(request.clone(), root.path(), &state).await.unwrap();
	check_restored(&request, &again);
	assert_eq!(again["accepted"], true, "{again}");
	assert_eq!(again["completed_request_revalidated"], true);
	assert_eq!(first["result"], again["result"]);
	assert_eq!(fs::read(directory.join("completion.json")).unwrap(), prior);
}

#[tokio::test]
async fn reference_owner_harmful_policy_is_rejected_and_restored() {
	let root = tempfile::tempdir().unwrap();
	let state = state(root.path());
	let mut request = fixture(root.path());
	request.declared_edit_cost = 10.;
	let first = execute(request.clone(), root.path(), &state).await.unwrap();
	check_restored(&request, &first);
	assert_eq!(first["accepted"], false);
	assert_eq!(first["outcome"], "rejected_and_restored");
	let record = fs::read(entry(&state).join("first_failure.json")).unwrap();
	let again = execute(request.clone(), root.path(), &state).await.unwrap();
	check_restored(&request, &again);
	assert_eq!(again["accepted"], false);
	assert_eq!(
		fs::read(entry(&state).join("first_failure.json")).unwrap(),
		record
	);
}

#[tokio::test]
async fn reference_owner_interrupted_request_restores_but_never_upgrades_to_acceptance() {
	let root = tempfile::tempdir().unwrap();
	let state = state(root.path());
	let request = fixture(root.path());
	let first = execute(request.clone(), root.path(), &state).await.unwrap();
	check_restored(&request, &first);
	fs::remove_file(entry(&state).join("completion.json")).unwrap();
	let recovered = execute(request.clone(), root.path(), &state).await.unwrap();
	check_restored(&request, &recovered);
	assert_eq!(recovered["accepted"], false);
	assert_eq!(recovered["interruption_recovery_verified"], true);
	assert_eq!(recovered["outcome"], "interrupted_rejected_and_restored");
	let again = execute(request, root.path(), &state).await.unwrap();
	assert_eq!(again["accepted"], false);
	assert_eq!(again["result"], recovered["result"]);
}

#[tokio::test]
async fn reference_owner_completed_missing_outputs_are_not_recreated() {
	for field in ["candidate", "restoration"] {
		let root = tempfile::tempdir().unwrap();
		let state = state(root.path());
		let request = fixture(root.path());
		let first = execute(request.clone(), root.path(), &state).await.unwrap();
		check_restored(&request, &first);
		let path = PathBuf::from(first[field]["artifact_path"].as_str().unwrap());
		fs::remove_dir_all(path.parent().unwrap()).unwrap();
		let result = execute(request, root.path(), &state).await.unwrap();
		assert_eq!(result["accepted"], false);
		assert_eq!(result["current_durable_completion"], false);
		assert_eq!(result["completed_request_revalidated"], false);
		assert!(!path.exists());
	}
}

#[tokio::test]
async fn reference_owner_tampered_manifest_or_candidate_refuses_prior_completion() {
	for manifest in [false, true] {
		let root = tempfile::tempdir().unwrap();
		let state = state(root.path());
		let request = fixture(root.path());
		let first = execute(request.clone(), root.path(), &state).await.unwrap();
		check_restored(&request, &first);
		let mut path = PathBuf::from(first["candidate"]["artifact_path"].as_str().unwrap());
		if manifest {
			path = path.parent().unwrap().join("manifest.json");
		}
		let mut bytes = fs::read(&path).unwrap();
		let n = bytes.len() - 1;
		bytes[n] ^= 1;
		fs::write(&path, bytes).unwrap();
		let result = execute(request, root.path(), &state).await.unwrap();
		assert_eq!(result["accepted"], false);
		assert_eq!(result["current_durable_completion"], false);
		assert_eq!(result["completed_request_revalidated"], false);
	}
}

#[tokio::test]
async fn reference_owner_malformed_oversize_or_rebound_completion_never_recreates_outputs() {
	for fault in ["malformed", "oversize", "binding"] {
		let root = tempfile::tempdir().unwrap();
		let state = state(root.path());
		let request = fixture(root.path());
		let first = execute(request.clone(), root.path(), &state).await.unwrap();
		check_restored(&request, &first);
		let directory = entry(&state);
		let completion = directory.join("completion.json");
		let missing_inverse =
			PathBuf::from(first["restoration"]["artifact_path"].as_str().unwrap());
		fs::remove_dir_all(missing_inverse.parent().unwrap()).unwrap();
		let replacement = match fault {
			"malformed" => b"{not-json".to_vec(),
			"oversize" => vec![b' '; 1024 * 1024 + 1],
			_ => {
				let mut v: Value = serde_json::from_slice(&fs::read(&completion).unwrap()).unwrap();
				v["intent_sha256"] = json!("0".repeat(64));
				serde_json::to_vec(&v).unwrap()
			}
		};
		fs::write(&completion, &replacement).unwrap();
		let artifacts = fs::read_dir(state.join("weight-artifacts-v1"))
			.unwrap()
			.count();
		assert!(
			execute(request, root.path(), &state).await.is_err(),
			"{fault}"
		);
		assert_eq!(fs::read(&completion).unwrap(), replacement);
		assert!(!missing_inverse.exists());
		assert_eq!(
			fs::read_dir(state.join("weight-artifacts-v1"))
				.unwrap()
				.count(),
			artifacts
		);
	}
}

#[tokio::test]
async fn reference_owner_completed_request_cannot_regain_acceptance_after_retained_rejection() {
	let root = tempfile::tempdir().unwrap();
	let state = state(root.path());
	let request = fixture(root.path());
	let first = execute(request.clone(), root.path(), &state).await.unwrap();
	check_restored(&request, &first);
	assert_eq!(first["accepted"], true);
	let directory = entry(&state);
	let completion = fs::read(directory.join("completion.json")).unwrap();
	let inverse = PathBuf::from(first["restoration"]["artifact_path"].as_str().unwrap());
	let inverse_directory = inverse.parent().unwrap();
	let model = fs::read(&inverse).unwrap();
	let manifest = fs::read(inverse_directory.join("manifest.json")).unwrap();
	fs::remove_dir_all(inverse_directory).unwrap();
	let rejected = execute(request.clone(), root.path(), &state).await.unwrap();
	assert_eq!(rejected["accepted"], false);
	let first_failure = fs::read(directory.join("first_failure.json")).unwrap();
	fs::create_dir(inverse_directory).unwrap();
	fs::set_permissions(inverse_directory, fs::Permissions::from_mode(0o700)).unwrap();
	for (name, bytes) in [("model.safetensors", model), ("manifest.json", manifest)] {
		let path = inverse_directory.join(name);
		fs::write(&path, bytes).unwrap();
		fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
	}
	let replay = execute(request, root.path(), &state).await.unwrap();
	assert_eq!(replay["previous_rejection_retained"], true);
	assert_eq!(replay["accepted"], false);
	assert_eq!(replay["restored_original_bytes"], true);
	assert_eq!(replay["current_durable_completion"], false);
	assert_eq!(
		fs::read(directory.join("completion.json")).unwrap(),
		completion
	);
	assert_eq!(
		fs::read(directory.join("first_failure.json")).unwrap(),
		first_failure
	);
}

#[tokio::test]
async fn reference_owner_source_or_law_rebinding_is_refused_before_publication() {
	for fault in ["source", "reference", "profile", "physics"] {
		let root = tempfile::tempdir().unwrap();
		let state = state(root.path());
		let mut request = fixture(root.path());
		match fault {
			"source" => {
				let mut b = fs::read(&request.path).unwrap();
				let n = b.len() - 1;
				b[n] ^= 1;
				fs::write(&request.path, b).unwrap();
			}
			"reference" => {
				let r = request.environment_reference.as_mut().unwrap();
				r.packet_json.push(' ');
				r.expected_packet_sha256 = sha(r.packet_json.as_bytes());
			}
			"profile" => request.profile = policy::NORMALIZED_PROFILE.into(),
			_ => {
				let mut v: Value =
					serde_json::from_str(&request.candidate_checkpoint_json).unwrap();
				v["confusion"][0][0] = json!(0.5);
				request.candidate_checkpoint_json = v.to_string();
				request.expected_candidate_checkpoint_sha256 =
					sha(request.candidate_checkpoint_json.as_bytes());
			}
		}
		assert!(
			execute(request, root.path(), &state).await.is_err(),
			"{fault}"
		);
		assert!(!state.join("weight-artifacts-v1").exists());
	}
}

#[tokio::test]
async fn reference_plan_is_read_only_and_finite_request_hash_keeps_shared_intent_quota() {
	let root = tempfile::tempdir().unwrap();
	let state = state(root.path());
	let mut request = fixture(root.path());
	request.operation = Operation::Plan;
	let result = execute(request, root.path(), &state).await.unwrap();
	assert_eq!(result["artifacts_published"], false);
	assert!(!state.join("weight-artifacts-v1").exists());
	assert!(!state.join("weight-guard-journal-v1").exists());
}
