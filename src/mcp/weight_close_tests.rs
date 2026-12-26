// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Isolated crash-window and receipt tests; no runtime host or process is contacted.

use super::*;
use std::collections::VecDeque;
use std::sync::Mutex;

fn terminal_status(id: &str) -> Value {
	json!({"job_id":id,"state":"succeeded","exit_code":0,
		"terminal_publication_confirmed":true,"output_complete":true,"output_durable":true})
}

fn running() -> Value {
	json!({"job_id":"worker-original","state":"running"})
}

struct MockState {
	client: Value,
	workers: VecDeque<Value>,
	stdout: Vec<u8>,
	starts: usize,
	launches: usize,
	reads: usize,
	waits: usize,
	cancels: usize,
	start_spec: Option<Value>,
	lost_start_ack: bool,
	lost_cancel_ack: bool,
	cancel_stops: bool,
}

struct MockJobs(Mutex<MockState>);

impl MockJobs {
	fn new(session: &str) -> Self {
		Self(Mutex::new(MockState {
			client:terminal_status("close-original"),
			workers:VecDeque::from([running(),terminal_status("worker-original")]),
			stdout:format!("{}\n",json!({"id":"close","ok":true,"result":{"session_id":session,"closed":true,"cost":{"worker_wall_seconds":0.001}}})).into_bytes(),
			starts:0,launches:0,reads:0,waits:0,cancels:0,start_spec:None,
			lost_start_ack:false,lost_cancel_ack:false,cancel_stops:false,
		}))
	}
}

impl CloseJobs for MockJobs {
	async fn start(&self, params: ProcessStartParams) -> Result<String> {
		let mut s = self.0.lock().unwrap();
		s.starts += 1;
		let spec = serde_json::to_value(&params)?;
		if let Some(original) = &s.start_spec {
			assert_eq!(*original, spec, "same key must keep exact process request");
		} else {
			s.start_spec = Some(spec);
			s.launches += 1;
		}
		assert!(params
			.idempotency_key
			.as_ref()
			.unwrap()
			.starts_with("weight-call-ws_"));
		let request: Value = serde_json::from_str(params.stdin.as_ref().unwrap())?;
		assert_eq!(request["op"], "close");
		assert_eq!(request["id"], "close");
		if s.lost_start_ack {
			s.lost_start_ack = false;
			bail!("lost original admission acknowledgement");
		}
		Ok(json!({"job":{"id":"close-original","host":"fixture"}}).to_string())
	}
	async fn wait(&self, params: ProcessWaitParams) -> Result<String> {
		let mut s = self.0.lock().unwrap();
		s.waits += 1;
		let value = if params.job_id == "close-original" {
			s.client.clone()
		} else {
			assert_eq!(params.job_id, "worker-original");
			if s.workers.len() > 1 {
				s.workers.pop_front().unwrap()
			} else {
				s.workers.front().unwrap().clone()
			}
		};
		Ok(value.to_string())
	}
	async fn read(&self, params: ProcessReadParams) -> Result<String> {
		let mut s = self.0.lock().unwrap();
		s.reads += 1;
		assert_eq!(params.job_id, "close-original");
		assert_eq!(params.stdout_offset, Some(0));
		let hex = s
			.stdout
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect::<String>();
		Ok(json!({"job_id":"close-original","stdout":{"offset":0,"next_offset":s.stdout.len(),"size":s.stdout.len(),"eof":true,"bytes_hex":hex}}).to_string())
	}
	async fn cancel(&self, params: ProcessCancelParams) -> Result<String> {
		let mut s = self.0.lock().unwrap();
		s.cancels += 1;
		assert_eq!(params.job_id, "worker-original");
		if s.lost_cancel_ack {
			bail!("unknown cancellation acknowledgement");
		}
		if s.cancel_stops {
			s.workers = VecDeque::from([terminal_status("worker-original")]);
		}
		Ok(
			json!({"job_id":"worker-original","result":"term_sent","termination_confirmed":false})
				.to_string(),
		)
	}
}

fn fixture() -> (SessionIntent, JobBinding) {
	let profile:WeightWorkerProfile=serde_json::from_value(json!({
		"host":"fixture","python_executable":"/usr/bin/python3","worker_path":"/tmp/weight/worker.py",
		"worker_sha256":"a".repeat(64),"session_root":"/tmp/weight/sessions","input_roots":["/tmp/weight/models"],"allowed_providers":["fixture"]
	})).unwrap();
	let intent = SessionIntent {
		schema: "hepta.weight.session.v1".into(),
		session_id: "ws_000000000000000000000001".into(),
		profile_name: "fixture".into(),
		profile_digest: digest(&profile).unwrap(),
		profile,
		request_digest: "b".repeat(64),
		worker_request: json!({"id":"open","op":"open","params":{"cpu_threads":2}}),
		socket_path: "/tmp/weight/sessions/worker.sock".into(),
	};
	let worker = JobBinding {
		schema: "hepta.weight.job-binding.v1".into(),
		session_id: intent.session_id.clone(),
		request_digest: digest(&intent.worker_request).unwrap(),
		host: "fixture".into(),
		job_id: "worker-original".into(),
	};
	(intent, worker)
}

async fn state_root() -> (tempfile::TempDir, PathBuf) {
	let temp = tempfile::tempdir().unwrap();
	let root = temp.path().join("state");
	private_directory(&root).await.unwrap();
	(temp, root)
}

#[tokio::test]
async fn graceful_close_is_confirmed_only_after_original_ack_and_worker_terminal() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	let result: Value =
		serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap()).unwrap();
	assert_eq!(result["closed"], true);
	assert_eq!(result["cleanup_confirmed"], true);
	assert_eq!(result["worker_termination_confirmed"], true);
	assert_eq!(io.0.lock().unwrap().cancels, 0);
	let again: Value =
		serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap()).unwrap();
	assert_eq!(again, result);
	let s = io.0.lock().unwrap();
	assert_eq!(s.starts, 1);
	assert_eq!(s.reads, 1);
}

#[tokio::test]
async fn lost_admission_ack_reconciles_same_key_without_replaying_rpc() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	io.0.lock().unwrap().lost_start_ack = true;
	assert!(close_using(&root, &intent, &worker, &io).await.is_err());
	assert!(root
		.join(call_intent_name(&intent.session_id, "close"))
		.exists());
	assert!(!root.join(call_name(&intent.session_id, "close")).exists());
	let result: Value =
		serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap()).unwrap();
	assert_eq!(result["closed"], true);
	let s = io.0.lock().unwrap();
	assert_eq!(s.starts, 2);
	assert_eq!(s.launches, 1);
}

#[tokio::test]
async fn unknown_or_failed_close_never_cancels_or_claims_cleanup() {
	let cases = [
		json!({"state":"running"}),
		json!({"state":"unknown"}),
		json!({"state":"effect_unknown","effect_outcome":"unknown"}),
		json!({"state":"succeeded","terminal_publication_confirmed":false}),
		json!({"state":"succeeded","output_complete":false}),
		json!({"state":"succeeded","output_durable":false}),
		json!({"state":"succeeded","status_authoritative":false}),
		json!({"state":"succeeded","outcome":"unknown"}),
		json!({"state":"failed","exit_code":1}),
		json!({"job_id":"substitute"}),
	];
	for fields in cases {
		let (_temp, root) = state_root().await;
		let (intent, worker) = fixture();
		let io = MockJobs::new(&intent.session_id);
		for (key, value) in fields.as_object().unwrap() {
			io.0.lock().unwrap().client[key] = value.clone();
		}
		for _ in 0..2 {
			let value: Value =
				serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap())
					.unwrap();
			assert_eq!(value["closed"], false);
			assert_eq!(value["cleanup_confirmed"], false);
		}
		let s = io.0.lock().unwrap();
		assert_eq!(s.starts, 1);
		assert_eq!(s.cancels, 0);
		assert_eq!(s.reads, 0);
	}
}

#[tokio::test]
async fn invalid_ack_or_extra_output_cannot_be_a_cleanup_receipt() {
	let (intent, _) = fixture();
	let good = format!(
		"{}\n",
		json!({"id":"close","ok":true,"result":{"session_id":intent.session_id,"closed":true}})
	);
	let values = [
		good.replace("\"close\"", "\"different\""),
		good.replace("\"closed\":true", "\"closed\":false"),
		good.replace(&intent.session_id, "different-session"),
		good.replace("\"ok\":true", "\"ok\":true,\"ok\":true"),
		good.replace("\"closed\":true", "\"closed\":true,\"closed\":true"),
		format!("debug log\n{good}"),
		format!("{good}{good}"),
		good.trim_end().to_string(),
	];
	for output in values {
		let (_temp, root) = state_root().await;
		let (intent, worker) = fixture();
		let io = MockJobs::new(&intent.session_id);
		io.0.lock().unwrap().stdout = output.into_bytes();
		assert!(close_using(&root, &intent, &worker, &io).await.is_err());
		assert!(!root
			.join(state_name(&intent.session_id, "cleanup"))
			.exists());
		assert_eq!(io.0.lock().unwrap().cancels, 0);
	}
}

#[tokio::test]
async fn cancellation_ack_does_not_prove_termination_and_is_not_resent() {
	for lost in [false, true] {
		let (_temp, root) = state_root().await;
		let (intent, worker) = fixture();
		let io = MockJobs::new(&intent.session_id);
		{
			let mut s = io.0.lock().unwrap();
			s.workers = VecDeque::from([running()]);
			s.lost_cancel_ack = lost;
		}
		for _ in 0..2 {
			let value: Value =
				serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap())
					.unwrap();
			assert_eq!(value["cleanup_confirmed"], true);
			assert_eq!(value["worker_termination_confirmed"], false);
			assert_eq!(value["closed"], false);
			assert_eq!(value["cancellation_intent_recorded"], true);
		}
		assert_eq!(io.0.lock().unwrap().cancels, 1);
		io.0.lock().unwrap().workers = VecDeque::from([terminal_status("worker-original")]);
		let value: Value =
			serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap())
				.unwrap();
		assert_eq!(value["closed"], true);
		assert_eq!(io.0.lock().unwrap().cancels, 1);
	}
}

#[tokio::test]
async fn confirmed_cleanup_allows_original_live_worker_cancel_then_observation() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	{
		let mut s = io.0.lock().unwrap();
		s.workers = VecDeque::from([running()]);
		s.cancel_stops = true;
	}
	let value: Value =
		serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap()).unwrap();
	assert_eq!(value["closed"], true);
	assert_eq!(io.0.lock().unwrap().cancels, 1);
}

#[tokio::test]
async fn unknown_worker_after_cleanup_is_not_signalled_or_freed() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	io.0.lock().unwrap().workers = VecDeque::from([
		running(),
		json!({"job_id":"worker-original","state":"finalizing","status_authoritative":false}),
	]);
	let value: Value =
		serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap()).unwrap();
	assert_eq!(value["cleanup_confirmed"], true);
	assert_eq!(value["closed"], false);
	assert_eq!(io.0.lock().unwrap().cancels, 0);
}

#[tokio::test]
async fn preexisting_terminal_or_unknown_worker_does_not_start_a_client() {
	for state in [
		terminal_status("worker-original"),
		json!({"job_id":"worker-original","state":"lost"}),
		json!({"job_id":"other-worker","state":"running"}),
	] {
		let (_temp, root) = state_root().await;
		let (intent, worker) = fixture();
		let io = MockJobs::new(&intent.session_id);
		io.0.lock().unwrap().workers = VecDeque::from([state]);
		let value: Value =
			serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap())
				.unwrap();
		assert_eq!(value["cleanup_confirmed"], false);
		assert_eq!(value["closed"], false);
		assert_eq!(io.0.lock().unwrap().starts, 0);
		assert_eq!(io.0.lock().unwrap().cancels, 0);
	}
}

#[tokio::test]
async fn corrupt_or_conflicting_close_binding_stays_fenced() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	let request = json!({"id":"close","op":"close","params":{"unexpected":true}});
	publish_record(
		&root,
		&call_intent_name(&intent.session_id, "close"),
		&request,
	)
	.await
	.unwrap();
	assert!(close_using(&root, &intent, &worker, &io).await.is_err());
	assert!(root.join(close_name(&intent.session_id)).exists());
	assert_eq!(io.0.lock().unwrap().starts, 0);
}

#[tokio::test]
async fn legacy_close_fence_is_preserved_without_claiming_old_cleanup() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	let original = json!({"session_id":intent.session_id,"worker_job_id":worker.job_id,"state":"close_requested"});
	publish_record(&root, &close_name(&intent.session_id), &original)
		.await
		.unwrap();
	close_using(&root, &intent, &worker, &io).await.unwrap();
	assert_eq!(
		read_record::<Value>(&root.join(close_name(&intent.session_id)))
			.await
			.unwrap(),
		original
	);
}

#[test]
fn partial_or_misattributed_output_cannot_be_a_cleanup_receipt() {
	let (intent, mut client) = fixture();
	client.job_id = "close-original".into();
	let bytes = format!(
		"{}\n",
		json!({"id":"close","ok":true,"result":{"session_id":intent.session_id,"closed":true}})
	)
	.into_bytes();
	let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
	let valid = json!({"job_id":"close-original","stdout":{"offset":0,"next_offset":bytes.len(),"size":bytes.len(),"eof":true,"bytes_hex":hex}});
	assert!(decode_ack(&valid, &client, &intent.session_id).is_ok());
	for (key, value) in [
		("offset", json!(1)),
		("next_offset", json!(1)),
		("eof", json!(false)),
		("size", json!(CLOSE_RESPONSE_BYTES + 1)),
		("bytes_hex", json!("zz")),
		("bytes_hex", Value::Null),
	] {
		let mut bad = valid.clone();
		bad["stdout"][key] = value;
		assert!(
			decode_ack(&bad, &client, &intent.session_id).is_err(),
			"{key}"
		);
	}
	let mut bad = valid;
	bad["job_id"] = json!("different-job");
	assert!(decode_ack(&bad, &client, &intent.session_id).is_err());
}

#[tokio::test]
async fn cancellation_intent_without_ack_never_replays_the_signal() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	io.0.lock().unwrap().workers = VecDeque::from([
		running(),
		json!({"job_id":"worker-original","state":"unknown"}),
	]);
	close_using(&root, &intent, &worker, &io).await.unwrap();
	let fence = json!({"session_id":intent.session_id,"worker_job_id":worker.job_id,"close_job_id":"close-original","state":"cancel_intent_after_confirmed_cleanup"});
	publish_record(
		&root,
		&state_name(&intent.session_id, "cancel-intent"),
		&fence,
	)
	.await
	.unwrap();
	io.0.lock().unwrap().workers = VecDeque::from([running()]);
	let value: Value =
		serde_json::from_str(&close_using(&root, &intent, &worker, &io).await.unwrap()).unwrap();
	assert_eq!(value["closed"], false);
	assert_eq!(value["cancellation_intent_recorded"], true);
	assert_eq!(io.0.lock().unwrap().cancels, 0);
}

#[tokio::test]
async fn durable_completion_reopens_without_any_host_operation() {
	let (_temp, root) = state_root().await;
	let (intent, worker) = fixture();
	let io = MockJobs::new(&intent.session_id);
	close_using(&root, &intent, &worker, &io).await.unwrap();
	let recovered = MockJobs::new(&intent.session_id);
	{
		let mut s = recovered.0.lock().unwrap();
		s.client = json!({"state":"unknown"});
		s.workers.clear();
	}
	let value: Value = serde_json::from_str(
		&close_using(&root, &intent, &worker, &recovered)
			.await
			.unwrap(),
	)
	.unwrap();
	assert_eq!(value["closed"], true);
	let s = recovered.0.lock().unwrap();
	assert_eq!((s.starts, s.waits, s.reads, s.cancels), (0, 0, 0, 0));
}
