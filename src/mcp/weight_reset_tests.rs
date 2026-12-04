// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Native Reset admission, actual owner bytes and cancellation-capacity controls.

use super::*;
use serde_json::Value;

fn params() -> ResetCertificateParams {
	let plan = include_str!("weight_reset/fixtures/plan.json").to_owned();
	let certificate = include_str!("weight_reset/fixtures/certificate.json").to_owned();
	ResetCertificateParams {
		profile: PROFILE.into(),
		artifact_id: format!("wa1_{}", "0".repeat(64)),
		expected_candidate_sha256:
			"d33ce186aef4c12147012b2c8db433b0ee178f0e434610fa571e86993b89dd95".into(),
		expected_baseline_sha256: reset::BASELINE_SHA.into(),
		expected_implementation_sha256: identity::source_identity()["checker_source_sha256"]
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
	}
}

#[test]
fn wire_schema_forbids_agent_parameter_words_paths_and_scope_changes() {
	let base = serde_json::to_value(params()).unwrap();
	for field in [
		"candidate_f32_le_hex",
		"baseline_f32_le_hex",
		"path",
		"production_admission",
	] {
		let mut value = base.clone();
		value[field] = json!("3767bd3f");
		assert!(
			serde_json::from_value::<ResetCertificateParams>(value).is_err(),
			"{field}"
		);
	}
	let text = serde_json::to_string(&base).unwrap();
	let repeated = format!("{},\"artifact_id\":\"wa1_fake\"}}", &text[..text.len() - 1]);
	assert!(serde_json::from_str::<ResetCertificateParams>(&repeated).is_err());
}

#[test]
fn whole_operation_deadline_and_native_identity_are_enforced_before_owner_read() {
	let mut request = params();
	assert!(admit(&request, Instant::now() - Duration::from_secs(1)).is_err());
	request.expected_implementation_sha256 = identity::STANDALONE_V2.into();
	assert!(admit(&request, Instant::now() + Duration::from_secs(30))
		.unwrap_err()
		.to_string()
		.contains("identity differs"));
	request = params();
	request.profile.push_str(".market");
	assert!(admit(&request, Instant::now() + Duration::from_secs(30)).is_err());
	request = params();
	request.plan_json = "x".repeat(32 * 1024 + 1);
	assert!(admit(&request, Instant::now() + Duration::from_secs(30)).is_err());
	request = params();
	request.source_files[0].utf8_contents = "x".repeat(64 * 1024 + 1);
	assert!(admit(&request, Instant::now() + Duration::from_secs(30)).is_err());
}

#[tokio::test]
async fn cancelled_rpc_keeps_capacity_through_blocking_work_and_final_owner_phase() {
	let workers = Arc::new(Semaphore::new(1));
	let (started_tx, started_rx) = tokio::sync::oneshot::channel();
	let (release_tx, release_rx) = std::sync::mpsc::channel();
	let (final_tx, final_rx) = tokio::sync::oneshot::channel();
	let (done_tx, done_rx) = tokio::sync::oneshot::channel();
	let caller = tokio::spawn(run_retained(
		workers.clone(),
		move |permit, end| async move {
			let permit = tokio::task::spawn_blocking(move || {
				started_tx.send(()).unwrap();
				release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
				permit
			})
			.await
			.unwrap();
			final_tx.send(()).unwrap();
			done_rx.await.unwrap();
			check_deadline(end)?;
			drop(permit);
			Ok("finished".into())
		},
	));
	started_rx.await.unwrap();
	caller.abort();
	assert!(caller.await.unwrap_err().is_cancelled());
	assert_eq!(workers.available_permits(), 0);
	let refused = run_retained(workers.clone(), |_p, _e| async {
		panic!("busy work must not be queued")
	})
	.await
	.unwrap_err();
	assert!(refused.to_string().contains("busy"));
	release_tx.send(()).unwrap();
	final_rx.await.unwrap();
	assert_eq!(workers.available_permits(), 0);
	done_tx.send(()).unwrap();
	let permit = tokio::time::timeout(Duration::from_secs(5), workers.clone().acquire_owned())
		.await
		.unwrap()
		.unwrap();
	drop(permit);
	assert_eq!(workers.available_permits(), 1);
}

#[cfg(target_os = "linux")]
async fn artifact(
	word: &str,
) -> (
	tempfile::TempDir,
	PathBuf,
	Vec<PathBuf>,
	ResetCertificateParams,
) {
	use crate::mcp::weight_tensor::{ExactElementEdit, PatchTensorParams};
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().canonicalize().unwrap();
	let state = root.join("state");
	let source = root.join("baseline.safetensors");
	tokio::fs::write(&source, reset::fixed_baseline())
		.await
		.unwrap();
	let receipt = crate::mcp::weight_artifact::apply_with_roots(
		PatchTensorParams {
			path: source.to_string_lossy().into_owned(),
			expected_sha256: reset::BASELINE_SHA.into(),
			tensor_name: "reset_r".into(),
			edits: vec![ExactElementEdit {
				index: 0,
				expected_hex: "0000003f".into(),
				replacement_hex: word.into(),
			}],
		},
		std::slice::from_ref(&root),
		&state,
		None,
		None,
	)
	.await
	.unwrap();
	let mut request = params();
	request.artifact_id = receipt["artifact_id"].as_str().unwrap().into();
	request.expected_candidate_sha256 = receipt["sha256"].as_str().unwrap().into();
	(temp, state, vec![root], request)
}

#[cfg(target_os = "linux")]
async fn run(
	request: ResetCertificateParams,
	state: PathBuf,
	roots: Vec<PathBuf>,
) -> Result<String> {
	run_retained(Arc::new(Semaphore::new(1)), move |permit, end| {
		execute(request, roots, state, Arc::new(permit), end)
	})
	.await
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn actual_owner_word_is_proved_and_restores_all_original_bytes() {
	let (_temp, state, roots, request) = artifact("3767bd3f").await;
	let text = run(request.clone(), state.clone(), roots.clone())
		.await
		.unwrap();
	let result: Value = serde_json::from_str(&text).unwrap();
	assert_eq!(result["owner"]["candidate_f32_le_hex"], "3767bd3f");
	assert_eq!(result["owner"]["baseline_f32_le_hex"], "0000003f");
	assert_eq!(result["proof"]["leaf_count"], 108);
	assert_eq!(result["proof"]["complete_original_domain_coverage"], true);
	assert_ne!(
		result["proof"]["checker_source_sha256"],
		identity::STANDALONE_V2
	);
	for key in [
		"effect_authority",
		"production_admission",
		"incumbent_adoption",
		"artifact_written",
		"live_parameters_modified",
	] {
		assert_eq!(result[key], false, "{key}");
	}
	let restored = crate::mcp::weight_artifact::restore_with_state(&request.artifact_id, &state)
		.await
		.unwrap();
	assert_eq!(restored["sha256"], reset::BASELINE_SHA);
	assert_eq!(
		tokio::fs::read(restored["artifact_path"].as_str().unwrap())
			.await
			.unwrap(),
		reset::fixed_baseline()
	);
	assert_eq!(
		tokio::fs::read(roots[0].join("baseline.safetensors"))
			.await
			.unwrap(),
		reset::fixed_baseline()
	);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn owner_word_overrides_certificate_and_bad_proof_still_allows_exact_restore() {
	let (_temp, state, roots, request) = artifact("00004040").await;
	let error = run(request.clone(), state.clone(), roots)
		.await
		.unwrap_err();
	assert!(
		error.to_string().contains("certificate parameter differs"),
		"{error:#}"
	);
	let restored = crate::mcp::weight_artifact::restore_with_state(&request.artifact_id, &state)
		.await
		.unwrap();
	assert_eq!(restored["sha256"], reset::BASELINE_SHA);
	let (_temp, state, roots, mut request) = artifact("3767bd3f").await;
	let mut cert: Value = serde_json::from_str(&request.certificate_json).unwrap();
	cert["global_gap_upper"] = json!(["0", "1"]);
	request.certificate_json = cert.to_string();
	request.expected_certificate_sha256 = identity::hash(request.certificate_json.as_bytes());
	let error = run(request.clone(), state.clone(), roots)
		.await
		.unwrap_err();
	assert!(
		error.to_string().contains("global gap upper differs"),
		"{error:#}"
	);
	let restored = crate::mcp::weight_artifact::restore_with_state(&request.artifact_id, &state)
		.await
		.unwrap();
	assert_eq!(restored["sha256"], reset::BASELINE_SHA);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn altered_fixed_law_and_incomplete_coverage_are_rejected_after_checksum_rebinding() {
	let (_temp, state, roots, request) = artifact("3767bd3f").await;
	for kind in ["law", "coverage"] {
		let mut bad = request.clone();
		let mut cert: Value = serde_json::from_str(&bad.certificate_json).unwrap();
		if kind == "law" {
			cert["contract"]["edit_fee"] = json!(["0", "1"]);
		} else {
			cert["leaves"][1]["left"] = cert["leaves"][0]["left"].clone();
		}
		bad.certificate_json = cert.to_string();
		bad.expected_certificate_sha256 = identity::hash(bad.certificate_json.as_bytes());
		let error = run(bad, state.clone(), roots.clone()).await.unwrap_err();
		assert!(
			error.to_string().contains(if kind == "law" {
				"altered physical"
			} else {
				"partition has a gap"
			}),
			"{kind}: {error:#}"
		);
	}
}
