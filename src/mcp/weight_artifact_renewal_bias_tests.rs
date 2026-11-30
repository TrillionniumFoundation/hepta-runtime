// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//! Actual native graph/Plan/owned-file control using explicitly manufactured source authority.
use super::*;
use crate::mcp::rea_model::session::{self, weight::renewal_source::Source};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::Ordering;

async fn private_dir(path: &Path) {
	tokio::fs::create_dir(path).await.unwrap();
	tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
}

async fn retained_fixture(root: &Path, label: &str) -> Input {
	let mut fields = serde_json::Map::new();
	fields.insert(
		label.into(),
		json!({"dtype":"U8","shape":[1],"data_offsets":[0,1]}),
	);
	let header = serde_json::to_vec(&fields).unwrap();
	let mut bytes = (header.len() as u64).to_le_bytes().to_vec();
	bytes.extend(header);
	bytes.push(1);
	let path = root.join("workspace").join(format!("{label}.safetensors"));
	tokio::fs::write(&path, &bytes).await.unwrap();
	let scope = session::Scope::current("native-bias-owner").unwrap();
	let opened = session::open_with_admission(
		&scope,
		&session::OpenModelSessionParams {
			path: path.to_string_lossy().into(),
			expected_sha256: digest(&bytes),
		},
		(),
	)
	.await
	.unwrap();
	Input {
		session_id: opened["session_id"].as_str().unwrap().into(),
		capsule_sha256: digest(&bytes),
	}
}

#[tokio::test]
async fn owned_native_plan_survives_response_cancel_and_restores_without_source_or_proof() {
	let temp = tempfile::tempdir().unwrap();
	tokio::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let base = temp.path();
	for name in ["workspace", "state", "fence"] {
		private_dir(&base.join(name)).await;
	}
	for (name, raw) in [
		(".owner.lock", Vec::new()),
		(
			".owner.json",
			serde_json::to_vec(&json!({
				"schema":"hepta-effect-owner-fence-v1","owner":"v4","epoch":7,
				"phase":"admitting","state_root":base.join("state"),"predecessor_state_root":null
			}))
			.unwrap(),
		),
	] {
		let path = base.join("fence").join(name);
		tokio::fs::write(&path, raw).await.unwrap();
		tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
			.await
			.unwrap();
	}
	std::env::set_var("HEPTA_EFFECT_OWNER_FENCE_DIR", base.join("fence"));
	std::env::set_var("HEPTA_EFFECT_OWNER_SELF", "v4");
	std::env::set_var("HEPTA_EFFECT_OWNER_FENCE_REQUIRED", "1");
	runtime::init_runtime(
		serde_json::from_value(json!({
			"state_dir":base.join("state"),"controller_workspace_roots":[base.join("workspace")],
			"hosts":{"denied":{"ssh_target":"never-native-bias-test",
				"remote_state_dir":base.join("unused"),"allow_execute":false,
				"allow_pty":false,"allow_write":false,"allow_job_network":false}}
		}))
		.unwrap(),
	)
	.unwrap();

	let input = retained_fixture(base, "fixture").await;
	let authority = Authority::fixture_identity("native-bias-owner").unwrap();
	// Production source admission does not admit the manufactured tensor envelope.
	assert!(authority.native_source(&input).await.is_err());
	let source = Source::fixture(authority.binding());
	let semantic = compiler::semantic(&source).unwrap();
	let attempt = id(&semantic).unwrap();
	let state = base.join("state");
	assert!(execute_admitted(
		Source::fixture(authority.binding()),
		input.clone(),
		"f".repeat(64),
		&authority,
		&state
	)
	.await
	.is_err());
	assert!(
		!tokio::fs::try_exists(state.join("weight-cohort-journal-v1"))
			.await
			.unwrap()
	);

	// A known busy slot consumes neither graph work nor the durable semantic claim.
	let occupied = weight_semantic::reserve_shared_worker().unwrap();
	assert!(execute_admitted(
		Source::fixture(authority.binding()),
		input.clone(),
		attempt.clone(),
		&authority,
		&state
	)
	.await
	.is_err());
	assert!(
		!tokio::fs::try_exists(state.join("weight-cohort-journal-v1"))
			.await
			.unwrap()
	);
	drop(occupied);

	let admission = runtime::effect_owner_fence::admit_new_effect()
		.await
		.unwrap();
	let guards = owner_guards_from_admission(admission).await.unwrap();
	PAUSE_AFTER_CLAIM.store(true, Ordering::SeqCst);
	let run_id = attempt.clone();
	let run_state = state.clone();
	let run_input = input.clone();
	let waiter = tokio::spawn(async move {
		retained_transaction(guards, async move {
			execute_admitted(source, run_input, run_id, &authority, &run_state).await
		})
		.await
	});
	tokio::time::timeout(Duration::from_secs(10), CLAIM_OBSERVED.notified())
		.await
		.unwrap();
	let directory = state.join("weight-cohort-journal-v1").join(&attempt);
	let claim = read(&directory, CLAIM).await.unwrap();
	assert_eq!(claim["budget_charged_before_native_worker"], true);
	assert!(!tokio::fs::try_exists(directory.join(EXECUTION))
		.await
		.unwrap());
	waiter.abort();
	assert!(waiter.await.unwrap_err().is_cancelled());
	let fence = tokio::fs::OpenOptions::new()
		.read(true)
		.write(true)
		.open(base.join("fence/.owner.lock"))
		.await
		.unwrap()
		.into_std()
		.await;
	assert_ne!(
		unsafe { libc::flock(fence.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
		0
	);
	RELEASE_CLAIM.notify_one();
	tokio::time::timeout(Duration::from_secs(20), async {
		loop {
			if tokio::fs::try_exists(directory.join(TRIAL)).await.unwrap() {
				let mapping = read(&directory, TRIAL).await.unwrap();
				let path = state
					.join("weight-cohort-journal-v1")
					.join(mapping["journal_id"].as_str().unwrap())
					.join("renewal-q147-complete.json");
				if tokio::fs::try_exists(path).await.unwrap() {
					break;
				}
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.unwrap();
	PAUSE_AFTER_CLAIM.store(false, Ordering::SeqCst);
	tokio::time::timeout(Duration::from_secs(5), async {
		loop {
			if unsafe { libc::flock(fence.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
				unsafe {
					libc::flock(fence.as_raw_fd(), libc::LOCK_UN);
				}
				break;
			}
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	})
	.await
	.unwrap();

	let authority = Authority::fixture_identity("native-bias-owner").unwrap();
	let first = reconcile(&attempt, &authority, &state).await.unwrap();
	assert_eq!(first["trial"]["status"], "RESTORED");
	assert_eq!(first["trial"]["native_verified_plan_consumed"], true);
	assert_eq!(first["trial"]["quality_verified"], false);
	assert_eq!(first["trial"]["numeric_parity_verified"], false);
	assert_eq!(first["native_evidence_bytes_reverified"], true);
	assert_eq!(
		first["native_execution"]["original_five_pin_authentication"],
		false
	);
	let native_record = read_raw(&directory, EXECUTION).await.unwrap();
	let plan = read_raw(&directory, PLAN).await.unwrap();
	let portable: Value = serde_json::from_slice(&plan).unwrap();
	assert_eq!(
		portable["certificate"]["selected_bias_f64_le_hex"],
		"0000000000000080"
	);
	let inverse = PathBuf::from(
		first["trial"]["restoration"]["artifact_path"]
			.as_str()
			.unwrap(),
	);
	assert_eq!(
		tokio::fs::read(&inverse).await.unwrap(),
		crate::mcp::weight_renewal_q147::tests::fixture_gzip()
	);

	// A new actual owned capsule still cannot refresh the same semantic attempt.
	let wrapped = retained_fixture(base, "rewrapped").await;
	authority.revalidate_source(&wrapped).await.unwrap();
	let reused = execute_admitted(
		Source::fixture(authority.binding()),
		wrapped.clone(),
		attempt.clone(),
		&authority,
		&state,
	)
	.await
	.unwrap();
	assert_eq!(reused["trial"]["status"], "RESTORED");
	assert_eq!(
		read_raw(&directory, EXECUTION).await.unwrap(),
		native_record
	);
	let mut entries = tokio::fs::read_dir(state.join("weight-artifacts-v1"))
		.await
		.unwrap();
	let mut artifacts = 0;
	while entries.next_entry().await.unwrap().is_some() {
		artifacts += 1;
	}
	assert_eq!(artifacts, 2);
	for item in [&input, &wrapped] {
		let scope = session::Scope::current("native-bias-owner").unwrap();
		let (session_dir, _) = session::load(&scope, &item.session_id).await.unwrap();
		tokio::fs::remove_dir_all(session_dir).await.unwrap();
	}
	tokio::fs::remove_dir_all(base.join("workspace"))
		.await
		.unwrap();
	// Preserve the configured root so current policy can still be authorized.
	private_dir(&base.join("workspace")).await;
	let recovered = reconcile(&attempt, &authority, &state).await.unwrap();
	assert_eq!(recovered["trial"]["restoration_verified"], true);
	let foreign = Authority::fixture_identity("foreign-native-bias-owner").unwrap();
	assert!(reconcile(&attempt, &foreign, &state).await.is_err());

	// Optional evidence corruption must not prevent the already reserved byte inverse.
	let mut corrupt = plan;
	corrupt.push(b' ');
	tokio::fs::write(directory.join(PLAN), corrupt)
		.await
		.unwrap();
	let safe = reconcile(&attempt, &authority, &state).await.unwrap();
	assert_eq!(safe["trial"]["restoration_verified"], true);
	assert_eq!(safe["native_evidence_bytes_reverified"], false);
	assert_eq!(
		read_raw(&directory, EXECUTION).await.unwrap(),
		native_record
	);
	println!(
		"OWNED_NATIVE_BIAS_TRANSACTION_PROOF {}",
		json!({
			"manufactured_source_authority":true,"original_checkpoint_calls":0,
			"actual_native_execution":first["native_execution"],
			"real_retained_sessions":2,"durable_claim_precedes_graph":true,"busy_capacity_did_not_charge_semantic_attempt":true,
			"cancelled_waiter_did_not_release_effect_fence":true,
			"one_plan_changed_one_real_parameter":true,"mandatory_full_original_inverse":true,
			"rewrapping_did_not_recompute":true,"removed_sources_not_needed_for_inverse":true,
			"foreign_owner_refused":true,"damaged_proof_did_not_suppress_inverse":true,
			"cold_process_restart_tested_here":false
		})
	);
}
