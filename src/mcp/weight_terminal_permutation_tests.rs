// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Real synthetic graph gates, ownership and retained-caller controls.

use super::*;
use crate::mcp::weight_confidence_gauge::tests::{
	fixture as gauge_fixture, request as gauge_request, source as gauge_source,
};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::Notify;
use tokio::time::{timeout, Duration};

type Hook = (PathBuf, Arc<Notify>, Arc<Notify>);
static HOOK: OnceLock<Mutex<Option<Hook>>> = OnceLock::new();

pub(in crate::mcp) async fn after_candidate(state: &Path) {
	let hook = HOOK
		.get_or_init(|| Mutex::new(None))
		.lock()
		.unwrap()
		.clone();
	if let Some((expected, reached, release)) = hook {
		if state == expected {
			reached.notify_one();
			release.notified().await;
			*HOOK.get().unwrap().lock().unwrap() = None;
		}
	}
}

pub(in crate::mcp) fn creator(old: &crate::mcp::weight_confidence_gauge::Params) -> CreateParams {
	CreateParams {
		profile: owner::PROFILE.into(),
		expected_implementation_sha256: creator_implementation_sha256(),
		base_path: old.base_path.clone(),
		expected_base_sha256: old.expected_base_sha256.clone(),
		checkpoint_json: old.checkpoint_json.clone(),
		expected_checkpoint_sha256: old.expected_checkpoint_sha256.clone(),
	}
}

async fn qualified(
	old: &crate::mcp::weight_confidence_gauge::Params,
	root: &Path,
	state: &Path,
) -> Params {
	let created = owner::create_with_roots(creator(old), &[root.to_path_buf()], state)
		.await
		.unwrap();
	Params {
		operation: Operation::Roundtrip,
		profile: PROFILE.into(),
		expected_implementation_sha256: implementation_sha256(),
		candidate_program_artifact_id: created["candidate_program_artifact_id"]
			.as_str()
			.unwrap()
			.into(),
		base_path: old.base_path.clone(),
		expected_base_sha256: old.expected_base_sha256.clone(),
		checkpoint_json: old.checkpoint_json.clone(),
		expected_checkpoint_sha256: old.expected_checkpoint_sha256.clone(),
		worlds: old.worlds.clone(),
		declared_edit_cost: 0.,
		minimum_net_gain: 0.,
	}
}

fn install_runtime(root: &Path, state: &Path) {
	runtime::init_runtime(
		serde_json::from_value(json!({
			"state_dir":state,"controller_workspace_roots":[root],
			"hosts":{"unused":{"ssh_target":"unused.invalid","remote_state_dir":"/tmp/unused",
				"allow_execute":false,"allow_write":false,"allow_pty":false}}
		}))
		.unwrap(),
	)
	.unwrap();
}

#[tokio::test]
async fn terminal_swap_positive_keep_cost_and_numeric_error_verify_the_same_original_program() {
	for kind in 0..4 {
		let temp = tempfile::tempdir().unwrap();
		let state = temp.path().join("state");
		let old = if kind == 3 {
			let (mut a, mut b, w) = gauge_source(0.25);
			a["confusion"] = json!([[0.8, 0.5], [0.5, 0.5]]);
			b["confusion"] = a["confusion"].clone();
			gauge_request(temp.path(), a, b, w)
		} else {
			gauge_fixture(temp.path(), if kind == 1 { 0.75 } else { 0.25 })
		};
		let source = tokio::fs::read(&old.base_path).await.unwrap();
		let mut params = qualified(&old, temp.path(), &state).await;
		if kind == 2 {
			params.declared_edit_cost = 2.;
		}
		let result = run_with_roots(params, &[temp.path().to_path_buf()], &state)
			.await
			.unwrap();
		assert_eq!(result["accepted"], kind == 0, "{result}");
		assert_eq!(result["program_restoration_artifact_verified"], true);
		assert_eq!(result["original_model_bytes_preserved"], true);
		assert_eq!(result["changed_network_words"], 0);
		assert_eq!(result["tensor_patch_used"], false);
		assert_eq!(result["active_model_pointer_changed"], false);
		for artifact in ["candidate", "restoration"] {
			assert_eq!(
				tokio::fs::read(result[artifact]["artifact_path"].as_str().unwrap())
					.await
					.unwrap(),
				source
			);
		}
		assert_eq!(tokio::fs::read(&old.base_path).await.unwrap(), source);
		if kind == 3 {
			assert_eq!(
				result["quality"]["verdict"],
				"INCOMPLETE_OR_INVALID_EVALUATION"
			);
		} else {
			let world = &result["quality"]["worlds"][0];
			assert_eq!(world["changed_stop_or_continuation_actions"], 0);
			assert_eq!(world["certified_negative_states"], 0);
			assert_eq!(world["unresolved_states"], 0);
			assert_eq!(
				world["actual_verifier_endpoint_calls"],
				world["states_enumerated"]
			);
			assert_eq!(world["shared_endpoint_reuse_count"], 0);
			assert_eq!(world["native_additional_head_calls"], 0);
			assert_eq!(world["closed_nonnegative_delta_proof"], true);
			if kind == 1 {
				assert_eq!(world["root_gross_gain"]["lo"], 0.);
				assert_eq!(world["root_gross_gain"]["hi"], 0.);
			}
		}
	}
}

#[test]
fn terminal_audit_uses_same_state_bank_words_and_preserves_every_early_score_word() {
	let (original, _, public) = gauge_source(0.25);
	let program = policy::admit_terminal_permutation(original).unwrap();
	let public_json = public.to_string();
	let rows = policy::replay_terminal_permutation(
		&program,
		&public_json,
		&sha(public_json.as_bytes()),
		Instant::now() + Duration::from_secs(5),
	)
	.unwrap();
	assert!(!rows.is_empty());
	for row in rows {
		let old = row["baseline_scores_f64_le_hex"].as_str().unwrap();
		let new = row["candidate_scores_f64_le_hex"].as_str().unwrap();
		assert_eq!(&old[..64], &new[..64]);
		assert_eq!(&old[64..80], &new[80..96]);
		assert_eq!(&old[80..96], &new[64..80]);
		assert_eq!(row["candidate_action"], 4);
		assert_eq!(row["actual_policy_endpoint_calls"], 1);
		assert_eq!(row["actual_verifier_endpoint_calls"], 1);
		assert_eq!(row["shared_endpoint_reuse_count"], 0);
		assert_eq!(
			row["policy_endpoint_f64_le_hex"],
			row["verifier_endpoint_f64_le_hex"]
		);
		let bank = row["bank_f64_le_hex"].as_str().unwrap();
		assert_eq!(
			&bank[7 * 16..8 * 16],
			row["native_endpoint_f64_le_hex"].as_str().unwrap()
		);
	}
	assert!(policy::compare(
		&program,
		&[(public_json.clone(), sha(public_json.as_bytes()))],
		0.,
		0.,
		Instant::now() + Duration::from_secs(5)
	)
	.is_err());
}

#[tokio::test]
async fn structural_guard_rejects_rebinding_duplicate_world_and_unknown_wire_program() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = gauge_fixture(temp.path(), 0.25);
	let params = qualified(&old, temp.path(), &state).await;
	let mut bad = params.clone();
	bad.worlds.push(bad.worlds[0].clone());
	assert!(run_with_roots(bad, &[temp.path().to_path_buf()], &state)
		.await
		.is_err());
	let mut bad = params.clone();
	bad.candidate_program_artifact_id = format!("wa1_{}", "0".repeat(64));
	assert!(run_with_roots(bad, &[temp.path().to_path_buf()], &state)
		.await
		.is_err());
	let another = temp.path().join("same-bytes.safetensors");
	tokio::fs::copy(&params.base_path, &another).await.unwrap();
	let mut bad = params.clone();
	bad.base_path = another.display().to_string();
	assert!(run_with_roots(bad, &[temp.path().to_path_buf()], &state)
		.await
		.is_err());
	let mut wire = serde_json::to_value(params).unwrap();
	wire["candidate_checkpoint_json"] = json!("{}");
	assert!(serde_json::from_value::<Params>(wire).is_err());
	assert!(!state.join("weight-artifacts-v1").exists());
}

#[tokio::test]
async fn a_dropped_guard_caller_cannot_release_the_native_worker_before_restoration_verification() {
	let temp = tempfile::tempdir().unwrap();
	let state = temp.path().join("state");
	let old = gauge_fixture(temp.path(), 0.25);
	let params = qualified(&old, temp.path(), &state).await;
	let original = tokio::fs::read(&params.base_path).await.unwrap();
	let source = owner::capture_source(
		&source_params(&params),
		&[temp.path().to_path_buf()],
		&state,
	)
	.await
	.unwrap();
	let id = params.candidate_program_artifact_id.clone();
	install_runtime(temp.path(), &state);
	let reached = Arc::new(Notify::new());
	let release = Arc::new(Notify::new());
	*HOOK.get_or_init(|| Mutex::new(None)).lock().unwrap() =
		Some((state.clone(), reached.clone(), release.clone()));
	let waiter = tokio::spawn(async move { evaluate(params).await });
	timeout(Duration::from_secs(5), reached.notified())
		.await
		.unwrap();
	waiter.abort();
	assert!(weight_semantic::acquire_shared_worker().is_err());
	release.notify_one();
	timeout(Duration::from_secs(5), async {
		loop {
			if let Ok(permit) = weight_semantic::acquire_shared_worker() {
				drop(permit);
				break;
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.unwrap();
	owner::pin_pair(&id, &state, &source).await.unwrap();
	assert_eq!(tokio::fs::read(&old.base_path).await.unwrap(), original);
}
