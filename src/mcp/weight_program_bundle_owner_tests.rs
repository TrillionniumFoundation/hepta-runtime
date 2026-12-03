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

//! Durable-controller integration with an injected worker boundary. This is not
//! an authentication, seccomp or live-deployment qualification.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

async fn fixture(reward: f64) -> (tempfile::TempDir, Scope, ExecuteParams) {
	let temp = tempfile::tempdir().unwrap();
	let source = temp.path().join("source");
	tokio::fs::create_dir(&source).await.unwrap();
	let state = temp.path().join("state");
	tokio::fs::DirBuilder::new()
		.mode(0o700)
		.create(&state)
		.await
		.unwrap();
	let scope = Scope {
		state: tokio::fs::canonicalize(state).await.unwrap(),
		roots: vec![source.clone()],
		owner: core_json::sha(b"shared bundle injected-boundary owner"),
		policy: core_json::sha(b"shared bundle injected-boundary policy"),
	};
	let bytes = serde_json::to_vec(&bundle::tests::fixture(1., 0.5, reward)).unwrap();
	let path = source.join("request.json");
	tokio::fs::write(&path, &bytes).await.unwrap();
	let params = ExecuteParams {
		path: path.to_str().unwrap().into(),
		expected_sha256: core_json::sha(&bytes),
		request_id: "one-shared-owned-request".into(),
	};
	(temp, scope, params)
}

fn reply(header: &[u8], request: &[u8]) -> Value {
	let header: Value = core_json::parse(header).unwrap();
	let report = hepta_weight_program_native::transaction::run(
		hepta_weight_program_native::request::parse(request).unwrap(),
	)
	.unwrap();
	let mut reply = json!({"schema":"hepta.weight.native-program-reply.v1","ok":true,
		"correlation_id":header["correlation_id"],"request_sha256":header["payload_sha256"],
		"core_source_binding_sha256":weight_program_worker::core_binding_sha(),"named_source_bindings":weight_program_worker::source_bindings(),
		"reported_limits":{"address_space_bytes":768*1024*1024u64,"cpu_seconds":25,"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
		"post_read_guard_applied":true,"authorization_verified_here":false,"durable_receipt":false,"publication_performed":false,
		"production_eligible":false,"operation_report":report});
	reply["complete_reply_payload_sha256"] =
		json!(core_json::sha(&serde_json::to_vec(&reply).unwrap()));
	reply
}

#[tokio::test]
async fn shared_candidate_and_unavailability_replay_one_original_durable_result() {
	for (reward, status) in [
		(0.5, "ALL_GRAPHS_ACCEPTED_ONE_SHARED_CANDIDATE"),
		(0., "SOME_STRICT_GOAL_UNAVAILABLE_PARENT_RETAINED"),
	] {
		let (_temp, scope, params) = fixture(reward).await;
		let calls = Arc::new(AtomicUsize::new(0));
		let count = calls.clone();
		let done = execute_at(
			scope.clone(),
			params.clone(),
			(),
			move |header, request| async move {
				count.fetch_add(1, Ordering::SeqCst);
				Ok(reply(&header, &request))
			},
		)
		.await
		.unwrap();
		assert_eq!(done["status"], status);
		assert_eq!(done["durable_receipt"], true);
		assert_eq!(done["summary"]["captured_request_binding_verified"], true);
		assert_eq!(done["summary"]["owner_recomputed_neural_or_DP"], false);
		assert_eq!(
			done["artifacts"]["final_checkpoint"]["sha256"],
			done["summary"]["final_sha256"]
		);
		tokio::fs::remove_file(&params.path).await.unwrap();
		let again = execute_at(scope.clone(), params, (), |_, _| async {
			panic!("completed shared request redispatched")
		})
		.await
		.unwrap();
		assert_eq!(again["terminal_sha256"], done["terminal_sha256"]);
		assert_eq!(again["reused"], true);
		assert_eq!(calls.load(Ordering::SeqCst), 1);
		let queried = query_at(&scope, done["receipt_id"].as_str().unwrap())
			.await
			.unwrap();
		assert_eq!(queried["status"], status);
		terminal_tests::retained_terminal_corruption_is_refused(&scope, &done).await;
	}
}

#[tokio::test]
async fn shared_transport_unknown_is_not_a_claimed_rollback_or_automatic_retry() {
	let (_temp, scope, params) = fixture(0.5).await;
	let done = execute_at(scope.clone(), params.clone(), (), |_, _| async {
		Err(Failure("injected shared transport failure".into()))
	})
	.await
	.unwrap();
	assert_eq!(done["status"], "EXECUTION_UNCONFIRMED");
	assert_eq!(done["durable_receipt"], true);
	assert!(done["artifacts"]["final_checkpoint"].is_null());
	assert!(done["summary"]["transaction_rollback_verified"].is_null());
	let again = execute_at(scope.clone(), params, (), |_, _| async {
		panic!("unknown shared execution redispatched")
	})
	.await
	.unwrap();
	assert_eq!(again["terminal_sha256"], done["terminal_sha256"]);
	assert_eq!(again["reused"], true);
	terminal_tests::unconfirmed_terminal_rejects_a_fabricated_checkpoint(&scope, &done).await;
}
