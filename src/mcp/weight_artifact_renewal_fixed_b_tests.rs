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
	let permit = runtime::effect_owner_fence::admit_new_effect()
		.await
		.unwrap();
	let admission = std::sync::Arc::new(permit);
	let encoded = session::open(
		session::OpenModelSessionParams {
			path: path.to_string_lossy().into(),
			expected_sha256: digest(&bytes),
		},
		"native-fixed-b-owner",
		admission,
	)
	.await
	.unwrap();
	let opened: Value = serde_json::from_str(&encoded).unwrap();
	Input {
		session_id: opened["session_id"].as_str().unwrap().into(),
		capsule_sha256: digest(&bytes),
	}
}

#[tokio::test]
async fn fixed_b_registration_claim_failure_cancel_and_foreign_owner_do_not_replay() {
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
			"hosts":{"denied":{"ssh_target":"never-native-fixed-b-test",
				"remote_state_dir":base.join("unused"),"allow_execute":false,
				"allow_pty":false,"allow_write":false,"allow_job_network":false}}
		}))
		.unwrap(),
	)
	.unwrap();

    let input = retained_fixture(base, "fixture").await;
    let authority = Authority::fixture_identity("native-fixed-b-owner").unwrap();
    assert!(authority.native_source(&input).await.is_err());
    let source = Source::fixture(authority.binding());
    let attempt = id(&compiler::semantic(&source).unwrap()).unwrap();
    let state = base.join("state");
    assert!(execute_admitted(Source::fixture(authority.binding()),input.clone(),"f".repeat(64),&authority,&state).await.is_err());
    let occupied = weight_semantic::reserve_shared_worker().unwrap();
    assert!(execute_admitted(Source::fixture(authority.binding()),input.clone(),attempt.clone(),&authority,&state).await.is_err());
    assert!(!tokio::fs::try_exists(state.join("weight-cohort-journal-v1")).await.unwrap());
    drop(occupied);
    let guards = owner_guards_from_admission(runtime::effect_owner_fence::admit_new_effect().await.unwrap()).await.unwrap();
    PAUSE_AFTER_CLAIM.store(true, Ordering::SeqCst);
    let run_id=attempt.clone();let run_state=state.clone();let run_input=input.clone();
    let waiter=tokio::spawn(async move {
        retained_transaction(guards,async move {
            execute_admitted(source,run_input,run_id,&authority,&run_state).await
        }).await
    });
    tokio::time::timeout(Duration::from_secs(10),CLAIM_OBSERVED.notified()).await.unwrap();
    let directory=state.join("weight-cohort-journal-v1").join(&attempt);
    assert_eq!(read(&directory,CLAIM).await.unwrap()["budget_charged_before_native_worker"],true);
    assert!(!exists(&directory.join(EXECUTION)).await.unwrap());
    waiter.abort();assert!(waiter.await.unwrap_err().is_cancelled());
    let fence=tokio::fs::OpenOptions::new().read(true).write(true)
        .open(base.join("fence/.owner.lock")).await.unwrap().into_std().await;
    assert_ne!(unsafe{libc::flock(fence.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)},0);
    RELEASE_CLAIM.notify_one();
    tokio::time::timeout(Duration::from_secs(15),async {
        while !exists(&directory.join(EXECUTION)).await.unwrap() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    PAUSE_AFTER_CLAIM.store(false,Ordering::SeqCst);
    tokio::time::timeout(Duration::from_secs(5),async {
        loop {
            if unsafe{libc::flock(fence.as_raw_fd(),libc::LOCK_EX|libc::LOCK_NB)}==0 {
                unsafe{libc::flock(fence.as_raw_fd(),libc::LOCK_UN)};break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    let authority=Authority::fixture_identity("native-fixed-b-owner").unwrap();
    let original_record=read_raw(&directory,EXECUTION).await.unwrap();
    let result=reconcile(&attempt,&authority,&state).await.unwrap();
    assert_eq!(result["status"],"NATIVE_COMPUTE_FAILED_NO_PUBLICATION");
    assert_eq!(result["native_execution"]["work_counts"],json!({}));
    assert!(!exists(&directory.join(TRIAL)).await.unwrap());
    let wrapped=retained_fixture(base,"rewrapped").await;
    let replay=execute_admitted(Source::fixture(authority.binding()),wrapped.clone(),attempt.clone(),&authority,&state).await.unwrap();
    assert_eq!(replay,result);
    assert_eq!(read_raw(&directory,EXECUTION).await.unwrap(),original_record);
    for input in [&input,&wrapped] {authority.fixture_forget_source(input).await.unwrap();}
    assert_eq!(reconcile(&attempt,&authority,&state).await.unwrap(),result);
    let foreign=Authority::fixture_identity("foreign-fixed-b-owner").unwrap();
    assert!(reconcile(&attempt,&foreign,&state).await.is_err());
    println!("FIXED_B_REGISTERED_CLAIM_PROOF {}",json!({
        "durable_claim_before_computation":true,"response_cancel_kept_effect_owner":true,
        "unqualified_source_rejected_before_graph":true,"source_deleted_no_retry":true,
        "foreign_owner_refused":true,"native_graph_calls":0,"model_calls":0,
        "original_checkpoint_calls":0,"compiler_positive_path_qualified_here":false
    }));
}

