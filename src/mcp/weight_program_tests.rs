// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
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

//! Controller/storage tests. Injected replies exercise ownership and receipts,
//! not actual OS isolation or scientific correctness; the shipped worker has a
//! separate real-process qualification with actual checkpoints.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::TempDir;

async fn fixture() -> (TempDir, Scope, ExecuteParams) {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("source");
	tokio::fs::create_dir(&root).await.unwrap();
	let state = temp.path().join("state");
	let mut state_builder = tokio::fs::DirBuilder::new();
	state_builder.mode(0o700).create(&state).await.unwrap();
	let scope = Scope {
		state: tokio::fs::canonicalize(state).await.unwrap(),
		roots: vec![root.clone()],
		owner: core_json::sha(b"test authenticated owner"),
		policy: core_json::sha(b"test current policy"),
	};
	let bytes = br#"{"operation":"unsupported-controller-test"}"#;
	let path = root.join("request.json");
	tokio::fs::write(&path, bytes).await.unwrap();
	let params = ExecuteParams {
		path: path.to_str().unwrap().to_owned(),
		expected_sha256: core_json::sha(bytes),
		request_id: "one-original".into(),
	};
	(temp, scope, params)
}
fn bound_reply(header: Vec<u8>, report: Option<Value>) -> Value {
	let h: Value = core_json::parse(&header).unwrap();
	let mut reply = json!({"schema":"hepta.weight.native-program-reply.v1","ok":report.is_some(),
  "correlation_id":h["correlation_id"],"request_sha256":h["payload_sha256"],
  "core_source_binding_sha256":weight_program_worker::core_binding_sha(),
  "named_source_bindings":weight_program_worker::source_bindings(),
  "reported_limits":{"address_space_bytes":768*1024*1024_u64,"cpu_seconds":25,"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
  "post_read_guard_applied":true,"authorization_verified_here":false,"durable_receipt":false,
  "publication_performed":false,"production_eligible":false});
	if let Some(r) = report {
		reply["operation_report"] = r;
	} else {
		reply["reason"] = json!("kernel-rejected");
		reply["message"] = json!("Explicit injected test rejection; no native model execution.");
	}
	let hash = core_json::sha(&serde_json::to_vec(&reply).unwrap());
	reply["complete_reply_payload_sha256"] = json!(hash);
	reply
}
fn restored_fixture() -> Value {
	let bytes = b"controller storage fixture, not a neural checkpoint";
	let sha = core_json::sha(bytes);
	json!({"schema":"hepta.weight.native-transaction.v1","family":"safetensors_f32",
  "source_modified":false,"production_eligible":false,"accepted":false,"outcome":"rejected_and_restored",
  "session_parent_sha256":sha,"anchor_checkpoint_sha256":sha,"final_sha256":sha,
  "candidate_sha256":core_json::sha(b"rejected fixture"),"final_checkpoint_hex":core_json::hex(bytes),
  "rollback_words_verified":true,"rollback_complete_source_bytes_verified":true,"gate":null})
}
#[tokio::test]
async fn kernel_rejection_is_durable_and_exact_identity_never_dispatches_twice() {
	let (_temp, scope, params) = fixture().await;
	let calls = Arc::new(AtomicUsize::new(0));
	let count = calls.clone();
	let first = execute_at(
		scope.clone(),
		params.clone(),
		(),
		move |header, _| async move {
			count.fetch_add(1, Ordering::SeqCst);
			Ok(bound_reply(header, None))
		},
	)
	.await
	.unwrap();
	assert_eq!(first["status"], "KERNEL_REJECTED");
	assert_eq!(first["durable_receipt"], true);
	let id = first["receipt_id"].as_str().unwrap();
	// Reconciliation is a verified retained snapshot, not a fresh read of a live path.
	tokio::fs::remove_file(&params.path).await.unwrap();
	let repeated = execute_at(scope.clone(), params, (), |_, _| async {
		panic!("original request was dispatched twice")
	})
	.await
	.unwrap();
	assert_eq!(repeated["receipt_id"], id);
	assert_eq!(repeated["reused"], true);
	assert_eq!(calls.load(Ordering::SeqCst), 1);
	let query = query_at(&scope, id).await.unwrap();
	assert_eq!(query["terminal_sha256"], first["terminal_sha256"]);
}
#[tokio::test]
async fn conflicts_and_other_owner_or_policy_are_rejected_without_dispatch() {
	let (_temp, scope, params) = fixture().await;
	let first = execute_at(scope.clone(), params.clone(), (), |h, _| async {
		Ok(bound_reply(h, None))
	})
	.await
	.unwrap();
	let mut conflict = params.clone();
	conflict.expected_sha256 = core_json::sha(b"other bytes");
	assert!(execute_at(scope.clone(), conflict, (), |_, _| async {
		panic!("conflict dispatched")
	})
	.await
	.is_err());
	let id = first["receipt_id"].as_str().unwrap();
	let mut foreign = scope.clone();
	foreign.owner = core_json::sha(b"other owner");
	assert!(query_at(&foreign, id).await.is_err());
	foreign = scope;
	foreign.policy = core_json::sha(b"new policy");
	assert!(query_at(&foreign, id).await.is_err());
}
#[tokio::test]
async fn interrupted_committed_intent_is_unknown_and_never_reexecuted() {
	let (_temp, scope, params) = fixture().await;
	let id = receipt_id(&scope, &params.request_id).unwrap();
	let (send, receive) = tokio::sync::oneshot::channel();
	let work = tokio::spawn(execute_at(
		scope.clone(),
		params.clone(),
		(),
		move |_, _| async move {
			send.send(()).unwrap();
			std::future::pending::<std::result::Result<Value, Failure>>().await
		},
	));
	receive.await.unwrap();
	work.abort();
	assert!(work.await.unwrap_err().is_cancelled());
	let query = query_at(&scope, &id).await.unwrap();
	assert_eq!(query["status"], "EXECUTION_UNCONFIRMED");
	assert_eq!(query["durable_receipt"], false);
	let again = execute_at(scope, params, (), |_, _| async {
		panic!("unknown intent was replayed")
	})
	.await
	.unwrap();
	assert_eq!(again["status"], "EXECUTION_UNCONFIRMED");
	assert_eq!(again["reused"], true);
}
#[tokio::test]
async fn restored_final_bytes_and_both_page_commitments_are_enforced() {
	let (_temp, scope, params) = fixture().await;
	let result = execute_at(scope.clone(), params, (), |h, _| async {
		Ok(bound_reply(h, Some(restored_fixture())))
	})
	.await
	.unwrap();
	assert_eq!(result["status"], "REJECTED_AND_RESTORED");
	let read = ReadParams {
		receipt_id: result["receipt_id"].as_str().unwrap().into(),
		expected_terminal_sha256: result["terminal_sha256"].as_str().unwrap().into(),
		artifact: Artifact::FinalCheckpoint,
		expected_artifact_sha256: result["artifacts"]["final_checkpoint"]["sha256"]
			.as_str()
			.unwrap()
			.into(),
		offset: 0,
		length: 1,
	};
	let page = read_at(&scope, read.clone()).await.unwrap();
	assert_eq!(page["bytes_hex"], core_json::hex(b"c"));
	assert_eq!(page["complete_artifact_rehashed"], true);
	let mut stale = read.clone();
	stale.expected_terminal_sha256 = core_json::sha(b"wrong manifest");
	assert!(read_at(&scope, stale).await.is_err());
	stale = read.clone();
	stale.expected_artifact_sha256 = core_json::sha(b"wrong artifact");
	assert!(read_at(&scope, stale).await.is_err());
	let root = store::root(&scope.state, false).await.unwrap();
	let path = root
		.join(&read.receipt_id)
		.join("terminal/final.checkpoint");
	let mut bytes = tokio::fs::read(&path).await.unwrap();
	*bytes.last_mut().unwrap() ^= 1;
	tokio::fs::write(&path, bytes).await.unwrap();
	// The selected first byte is unchanged. The full stored artifact must still fail.
	assert!(read_at(&scope, read).await.is_err());
}
#[tokio::test]
async fn malformed_worker_reply_and_transport_failure_remain_unconfirmed() {
	for corrupt in [true, false] {
		let (_temp, scope, params) = fixture().await;
		let result = execute_at(
			scope.clone(),
			params.clone(),
			(),
			move |header, _| async move {
				if corrupt {
					let mut reply = bound_reply(header, None);
					reply["request_sha256"] = json!(core_json::sha(b"detached"));
					Ok(reply)
				} else {
					Err(Failure::output(
						"weight_program_execute",
						"injected transport completion failure",
					))
				}
			},
		)
		.await
		.unwrap();
		assert_eq!(result["status"], "EXECUTION_UNCONFIRMED");
		assert_eq!(result["durable_receipt"], true);
		assert!(result["artifacts"]["final_checkpoint"].is_null());
		let again = execute_at(scope, params, (), |_, _| async {
			panic!("unconfirmed execution was replayed")
		})
		.await
		.unwrap();
		assert_eq!(again["status"], "EXECUTION_UNCONFIRMED");
		assert_eq!(again["terminal_sha256"], result["terminal_sha256"]);
	}
}
#[tokio::test]
async fn input_hash_and_symlink_fail_before_any_intent_or_dispatch() {
	let (_temp, scope, mut params) = fixture().await;
	params.expected_sha256 = core_json::sha(b"different");
	assert!(execute_at(scope.clone(), params.clone(), (), |_, _| async {
		panic!("bad source dispatched")
	})
	.await
	.is_err());
	let id = receipt_id(&scope, &params.request_id).unwrap();
	assert!(query_at(&scope, &id).await.is_err());
	let link = scope.roots[0].join("alias.json");
	#[cfg(unix)]
	tokio::fs::symlink(&params.path, &link).await.unwrap();
	params.path = link.to_str().unwrap().into();
	assert!(execute_at(scope, params, (), |_, _| async {
		panic!("symlink source dispatched")
	})
	.await
	.is_err());
}

#[path = "weight_program_planner_tests.rs"]
mod planner_tests;
