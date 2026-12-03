// Copyright 2026 TrillionniumFoundation
// Licensed under the Apache License, Version 2.0.

//! Real durable-controller transitions with an injected worker boundary.
//! The manufactured model is evaluated by the native core, but these tests do
//! not exercise runtime authentication, seccomp or an external provider.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

async fn fixture(off_path: bool, rhs: f64) -> (tempfile::TempDir, Scope, ExecuteParams, Vec<u8>) {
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
		owner: core_json::sha(b"composed injected-boundary owner"),
		policy: core_json::sha(b"composed injected-boundary policy"),
	};
	let input = composed::tests::fixture(off_path, rhs);
	let bytes = serde_json::to_vec(&input).unwrap();
	let path = source.join("request.json");
	tokio::fs::write(&path, &bytes).await.unwrap();
	let params = ExecuteParams {
		path: path.to_str().unwrap().into(),
		expected_sha256: core_json::sha(&bytes),
		request_id: "one-original-composed-request".into(),
	};
	(temp, scope, params, bytes)
}

fn injected_reply(header: &[u8], request: &[u8]) -> Value {
	let h: Value = core_json::parse(header).unwrap();
	let r = hepta_weight_program_native::transaction::run(
		hepta_weight_program_native::request::parse(request).unwrap(),
	)
	.unwrap();
	let mut reply = json!({"schema":"hepta.weight.native-program-reply.v1","ok":true,
		"correlation_id":h["correlation_id"],"request_sha256":h["payload_sha256"],
		"core_source_binding_sha256":weight_program_worker::core_binding_sha(),
		"named_source_bindings":weight_program_worker::source_bindings(),
		"reported_limits":{"address_space_bytes":768*1024*1024u64,"cpu_seconds":25,
			"file_size_bytes":MAX_REPORT,"open_files":64,"core_file_bytes":0},
		"post_read_guard_applied":true,"authorization_verified_here":false,
		"durable_receipt":false,"publication_performed":false,"production_eligible":false,
		"operation_report":r});
	reply["complete_reply_payload_sha256"] =
		json!(core_json::sha(&serde_json::to_vec(&reply).unwrap()));
	reply
}

#[tokio::test]
async fn composed_accept_reject_and_abstain_retain_the_exact_final_artifact_once() {
	for (off_path, rhs, expected) in [
		(false, 0.5, "ACCEPTED_ON_SUPPLIED_EVIDENCE"),
		(true, 0.5, "REJECTED_AND_RESTORED"),
		(false, 4.0, "PLANNING_ABSTAINED_PARENT_RETAINED"),
	] {
		let (_temp, scope, params, bytes) = fixture(off_path, rhs).await;
		let calls = Arc::new(AtomicUsize::new(0));
		let count = calls.clone();
		let done = execute_at(
			scope.clone(),
			params.clone(),
			(),
			move |header, request| async move {
				count.fetch_add(1, Ordering::SeqCst);
				Ok(injected_reply(&header, &request))
			},
		)
		.await
		.unwrap();
		assert_eq!(done["status"], expected);
		assert_eq!(done["durable_receipt"], true);
		assert_eq!(done["summary"]["captured_request_binding_verified"], true);
		assert_eq!(done["summary"]["transaction_rollback_verified"], off_path);
		assert_eq!(done["summary"]["owner_recomputed_neural_or_DP"], false);
		let final_pin = &done["artifacts"]["final_checkpoint"];
		assert_eq!(final_pin["sha256"], done["summary"]["final_sha256"]);
		if expected != "ACCEPTED_ON_SUPPLIED_EVIDENCE" {
			let input: Value = core_json::parse(&bytes).unwrap();
			assert_eq!(final_pin["sha256"], input["anchor"]["sha256"]);
		}
		let page = read_at(
			&scope,
			ReadParams {
				receipt_id: done["receipt_id"].as_str().unwrap().into(),
				expected_terminal_sha256: done["terminal_sha256"].as_str().unwrap().into(),
				artifact: Artifact::FinalCheckpoint,
				expected_artifact_sha256: final_pin["sha256"].as_str().unwrap().into(),
				offset: 0,
				length: 32,
			},
		)
		.await
		.unwrap();
		assert_eq!(page["complete_artifact_rehashed"], true);
		assert_eq!(page["new_execution"], false);
		tokio::fs::remove_file(&params.path).await.unwrap();
		let again = execute_at(scope.clone(), params, (), |_, _| async {
			panic!("completed composed request redispatched")
		})
		.await
		.unwrap();
		assert_eq!(again["terminal_sha256"], done["terminal_sha256"]);
		assert_eq!(again["reused"], true);
		assert_eq!(calls.load(Ordering::SeqCst), 1);
		let query = query_at(&scope, done["receipt_id"].as_str().unwrap())
			.await
			.unwrap();
		assert_eq!(query["status"], expected);
	}
}

#[tokio::test]
async fn composed_interrupted_durable_intent_stays_unknown_and_never_claims_rollback() {
	let (_temp, scope, params, _) = fixture(false, 0.5).await;
	let id = receipt_id(&scope, &params.request_id).unwrap();
	let (send, receive) = tokio::sync::oneshot::channel();
	let task = tokio::spawn(execute_at(
		scope.clone(),
		params.clone(),
		(),
		move |_, _| async move {
			send.send(()).unwrap();
			std::future::pending::<std::result::Result<Value, Failure>>().await
		},
	));
	receive.await.unwrap();
	task.abort();
	assert!(task.await.unwrap_err().is_cancelled());
	let unknown = query_at(&scope, &id).await.unwrap();
	assert_eq!(unknown["status"], "EXECUTION_UNCONFIRMED");
	assert_eq!(unknown["durable_receipt"], false);
	assert_eq!(unknown["automatic_reexecution"], false);
	assert!(unknown["artifacts"]["final_checkpoint"].is_null());
	assert!(unknown["summary"]["transaction_rollback_verified"].is_null());
	let repeated = execute_at(scope, params, (), |_, _| async {
		panic!("unknown composed intent replayed")
	})
	.await
	.unwrap();
	assert_eq!(repeated["status"], "EXECUTION_UNCONFIRMED");
	assert_eq!(repeated["reused"], true);
}

#[tokio::test]
async fn composed_transport_failure_is_durable_unknown_without_a_final_checkpoint() {
	let (_temp, scope, params, _) = fixture(false, 0.5).await;
	let done = execute_at(scope.clone(), params.clone(), (), |_, _| async {
		Err(Failure(
			"injected missing final report, not proof of a rollback".into(),
		))
	})
	.await
	.unwrap();
	assert_eq!(done["status"], "EXECUTION_UNCONFIRMED");
	assert_eq!(done["durable_receipt"], true);
	assert!(done["artifacts"]["final_checkpoint"].is_null());
	assert!(done["summary"]["transaction_rollback_verified"].is_null());
	let again = execute_at(scope, params, (), |_, _| async {
		panic!("transport failure redispatched")
	})
	.await
	.unwrap();
	assert_eq!(again["terminal_sha256"], done["terminal_sha256"]);
	assert_eq!(again["reused"], true);
}
