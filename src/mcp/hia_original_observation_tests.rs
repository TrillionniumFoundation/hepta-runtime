// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
//! Explicit original identity, complete native wire validation and capability-limited recovery.

use super::*;
use crate::mcp::hia_provider::canonical;
use crate::mcp::runtime::jobs::request_digest;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const JOB: &str = "original-worker-1";

fn config() -> RuntimeConfig {
	serde_json::from_value(json!({
		"state_dir":"/controller/state","hosts":{"worker":{
			"ssh_target":"configured-worker","remote_state_dir":"/srv/jobs","platform":"linux",
			"allow_execute":true,"allow_write":true,
			"allowed_read_path_prefixes":["/srv","/usr/bin"],
			"allowed_write_path_prefixes":["/srv/hia-state"],
			"allowed_cwd_prefixes":["/srv/hepta"]
		}},
		"hia_worker":{"host":"worker","python_executable":"/usr/bin/python3",
			"working_directory":"/srv/hepta","state_root":"/srv/hia-state",
			"artifact_roots":["/srv/inputs"],"worker_sha256":"a".repeat(64),
			"backend_sha256":"b".repeat(64),"catalog_sha256":hia_contract::catalog_sha256(),
			"timeout_seconds":120,"memory_max_bytes":1073741824_u64}
	}))
	.unwrap()
}

fn arguments() -> Value {
	json!({"catalog_sha256":hia_contract::catalog_sha256(),"request_key":"original-key",
		"artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
		"source":{"kind":"utf8","text":"payload"}})
}

fn input(cfg: &RuntimeConfig) -> Params {
	let arguments = arguments();
	let prepared = prepare_request(
		cfg,
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	Params {
		tool: "hia_artifact".into(),
		arguments,
		original: OriginalBinding {
			host: "worker".into(),
			job_id: JOB.into(),
			request_sha256: prepared.worker.request_sha256,
			launch_nonce: "a".repeat(32),
		},
		timeout_seconds: 1,
	}
}

fn report(prepared: &PreparedRequest) -> Value {
	json!({"schema":"hia-agent-worker-report-v1","tool":prepared.worker.tool,
		"request_sha256":prepared.worker.request_sha256,"profile_sha256":prepared.worker.profile_sha256,
		"catalog_sha256":prepared.worker.catalog_sha256,"worker_sha256":prepared.profile.worker_sha256,
		"backend_sha256":prepared.profile.backend_sha256,"complete":true,
		"response":{"contract_version":hia_contract::CONTRACT_VERSION,"request_id":"worker-response",
			"status":"completed","result":{
				"artifact":{"id":"original-artifact","sha256":"d".repeat(64),"uri":"hia://artifacts/original-artifact"},
				"byte_length":"7","content_admitted_as_program":false,"execution_authority_granted":false}}})
}

fn envelope(prepared: &PreparedRequest, cfg: &RuntimeConfig, length: usize) -> Value {
	let host = cfg.host("worker").unwrap();
	json!({"observation_only":true,"reused":true,"retried_launch":false,"launch":null,
		"job":{"id":JOB,"host":prepared.params.host,"idempotency_key":prepared.params.idempotency_key,
			"request_digest":request_digest(&prepared.params).unwrap(),"ssh_target":host.ssh_target,
			"remote_job_dir":format!("/srv/jobs/jobs/{JOB}"),"execution_mode":host.execution_mode,
			"executable":prepared.params.executable,"args":prepared.params.args,"cwd":prepared.params.cwd,
			"env_keys":prepared.params.env.keys().collect::<Vec<_>>()},
		"status":{"job_id":JOB,"state":"succeeded","exit_code":0,"launch_nonce":"a".repeat(32),
			"at_unix_ms":1794050434735_u64,"cancelled":false,"timed_out":false,
			"terminal_publication_protocol":1,"terminal_publication_confirmed":true,
			"output_complete":true,"output_durable":true,
			"log_bytes":{"stdout":{"seen":length,"stored":length},"stderr":{"seen":0,"stored":0}},
			"log_errors":{"stdout":null,"stderr":null},"log_synced":{"stdout":true,"stderr":true},
			"log_truncated":{"stdout":false,"stderr":false}}})
}

fn page(params: &ProcessReadParams, bytes: &[u8]) -> Value {
	let part = |data: &[u8], offset: u64| {
		let offset = offset as usize;
		let end = (offset + params.limit.unwrap() as usize).min(data.len());
		let encoded: String = data[offset..end]
			.iter()
			.map(|b| format!("{b:02x}"))
			.collect();
		json!({"offset":offset,"next_offset":end,"size":data.len(),"eof":end==data.len(),"bytes_hex":encoded})
	};
	json!({"job_id":JOB,
		"stdout":part(bytes,params.stdout_offset.unwrap()),
		"stderr":part(&[],params.stderr_offset.unwrap())})
}

#[derive(Default)]
struct Calls {
	lookups: AtomicUsize,
	reads: AtomicUsize,
	pending_drops: AtomicUsize,
}
struct Pending(Arc<Calls>);
impl Drop for Pending {
	fn drop(&mut self) {
		self.0.pending_drops.fetch_add(1, Ordering::SeqCst);
	}
}

#[derive(Clone, Copy, Debug)]
enum Case {
	Complete,
	Missing,
	DeletedAfterRead,
	Rebound,
	ReboundAfterRead,
	Nonce,
	NonceAfterRead,
	Host,
	ProcessHash,
	Executable,
	Relaunch,
	Incomplete,
	ReportHash,
	ReportExtra,
	ReportIncomplete,
	DomainInvalid,
	Failed,
	Cancelled,
	TimedOut,
	PageInvalid,
	CancelLookup,
	CancelPage,
	DeadlineLookup,
	DeadlinePage,
	SynchronousLookup,
	SynchronousPage,
	SynchronousCancelPage,
}

async fn fixture(
	case: Case,
	change: impl FnOnce(&mut Params),
	pre_cancel: bool,
) -> (Result<Value>, Arc<Calls>) {
	let cfg = config();
	let mut params = input(&cfg);
	let prepared = prepare(&cfg, &params, Path::new("/controller")).unwrap();
	let exact = canonical(&serde_json::to_value(&prepared.params).unwrap()).unwrap();
	let mut report = report(&prepared);
	match case {
		Case::ReportHash => report["request_sha256"] = json!("f".repeat(64)),
		Case::ReportExtra => report["unexpected"] = json!(true),
		Case::ReportIncomplete => report["complete"] = json!(false),
		Case::DomainInvalid => {
			report["response"]["result"]["execution_authority_granted"] = json!(true)
		}
		_ => {}
	}
	let bytes = Arc::new(canonical(&report).unwrap());
	let raw = envelope(&prepared, &cfg, bytes.len());
	change(&mut params);
	let calls = Arc::new(Calls::default());
	let cancelled = CancellationToken::new();
	if pre_cancel {
		cancelled.cancel();
	}
	let lookup = |actual: ProcessStartParams| {
		assert_eq!(
			canonical(&serde_json::to_value(&actual).unwrap()).unwrap(),
			exact
		);
		let number = calls.lookups.fetch_add(1, Ordering::SeqCst);
		assert!(
			number < 2,
			"lookup retried outside original initial/final pair"
		);
		let mut raw = raw.clone();
		let calls = calls.clone();
		let cancelled = cancelled.clone();
		async move {
			if number == 0 && matches!(case, Case::SynchronousLookup) {
				std::thread::sleep(Duration::from_millis(1100));
			}
			if matches!(case, Case::CancelLookup | Case::DeadlineLookup) {
				let _pending = Pending(calls);
				if matches!(case, Case::CancelLookup) {
					cancelled.cancel();
				}
				std::future::pending::<()>().await;
			}
			if matches!(case, Case::Missing)
				|| (number == 1 && matches!(case, Case::DeletedAfterRead))
			{
				return Ok(None);
			}
			match case {
				Case::Rebound => raw["job"]["id"] = json!("replacement"),
				Case::ReboundAfterRead if number == 1 => raw["job"]["id"] = json!("replacement"),
				Case::Nonce => raw["status"]["launch_nonce"] = json!("b".repeat(32)),
				Case::NonceAfterRead if number == 1 => {
					raw["status"]["launch_nonce"] = json!("b".repeat(32))
				}
				Case::Host => raw["job"]["host"] = json!("other"),
				Case::ProcessHash => raw["job"]["request_digest"] = json!("b".repeat(64)),
				Case::Executable => raw["job"]["executable"] = json!("/usr/bin/false"),
				Case::Relaunch => raw["launch"] = json!({"started":true}),
				Case::Incomplete => raw["status"]["output_durable"] = json!(false),
				Case::Failed => {
					raw["status"]["state"] = json!("failed");
					raw["status"]["exit_code"] = json!(1);
				}
				Case::Cancelled => {
					raw["status"]["state"] = json!("cancelled");
					raw["status"]["exit_code"] = json!(-15);
					raw["status"]["cancelled"] = json!(true);
				}
				Case::TimedOut => {
					raw["status"]["state"] = json!("timed_out");
					raw["status"]["exit_code"] = json!(-9);
					raw["status"]["timed_out"] = json!(true);
				}
				_ => {}
			}
			Ok(Some(raw.to_string()))
		}
	};
	let read = |actual: ProcessReadParams| {
		assert_eq!(actual.host, "worker");
		assert_eq!(actual.job_id, JOB);
		calls.reads.fetch_add(1, Ordering::SeqCst);
		let bytes = bytes.clone();
		let calls = calls.clone();
		let cancelled = cancelled.clone();
		async move {
			if matches!(case, Case::SynchronousPage) {
				std::thread::sleep(Duration::from_millis(1100));
			}
			if matches!(case, Case::SynchronousCancelPage) {
				cancelled.cancel();
			}
			if matches!(case, Case::CancelPage | Case::DeadlinePage) {
				let _pending = Pending(calls);
				if matches!(case, Case::CancelPage) {
					cancelled.cancel();
				}
				std::future::pending::<()>().await;
			}
			let mut raw = page(&actual, &bytes);
			if matches!(case, Case::PageInvalid) {
				raw["stdout"]["next_offset"] = json!(1);
			}
			Ok(raw.to_string())
		}
	};
	let value = observe_with(
		&cfg,
		params,
		Path::new("/controller"),
		cancelled.clone(),
		lookup,
		read,
	)
	.await;
	(value, calls)
}

#[test]
fn preparation_reconstructs_only_the_exact_original_parameters_and_does_not_mutate_input() {
	let cfg = config();
	let params = input(&cfg);
	let before = canonical(&serde_json::to_value(&params).unwrap()).unwrap();
	let current = prepare(&cfg, &params, Path::new("/controller")).unwrap();
	let original = prepare_request(
		&cfg,
		&params.tool,
		params.arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		canonical(&serde_json::to_value(current).unwrap()).unwrap(),
		canonical(&serde_json::to_value(original).unwrap()).unwrap()
	);
	assert_eq!(
		before,
		canonical(&serde_json::to_value(params).unwrap()).unwrap()
	);
}

#[test]
fn schema_refuses_extra_fields_and_preserves_the_original_hia_catalog() {
	let base = serde_json::to_value(input(&config())).unwrap();
	let mut extra = base.clone();
	extra["start"] = json!(true);
	assert!(serde_json::from_value::<Params>(extra).is_err());
	let mut extra = base.clone();
	extra["original"]["executable"] = json!("/usr/bin/true");
	assert!(serde_json::from_value::<Params>(extra).is_err());
	let schema = serde_json::to_value(rmcp::schemars::schema_for!(Params)).unwrap();
	assert_eq!(schema["additionalProperties"], false);
	assert_eq!(schema["properties"]["timeout_seconds"]["minimum"], 1);
	assert_eq!(schema["properties"]["timeout_seconds"]["maximum"], 30);
	assert!(!hia_contract::TOOLS.contains(&"process_observe_hia"));
}

#[tokio::test]
async fn complete_original_report_retains_initial_page_and_final_authentication() {
	let (value, calls) = fixture(Case::Complete, |_| {}, false).await;
	let value = value.unwrap();
	assert_eq!(value["schema"], "hepta.hia.original-observation.v1");
	assert_eq!(value["status"], "completed");
	assert_eq!(value["observation_only"], true);
	assert_eq!(value["original"]["job_id"], JOB);
	assert_eq!(
		value["response"]["result"]["execution_authority_granted"],
		false
	);
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
	assert_eq!(calls.reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn missing_original_refuses_before_any_page_or_execution_capability() {
	let (value, calls) = fixture(Case::Missing, |_| {}, false).await;
	assert!(value
		.unwrap_err()
		.to_string()
		.contains("binding is missing"));
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
	assert_eq!(calls.reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn first_binding_mismatch_is_refused_before_any_page() {
	for case in [
		Case::Rebound,
		Case::Nonce,
		Case::Host,
		Case::ProcessHash,
		Case::Executable,
		Case::Relaunch,
		Case::Incomplete,
	] {
		let (value, calls) = fixture(case, |_| {}, false).await;
		assert!(value.is_err(), "{case:?}");
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 1, "{case:?}");
		assert_eq!(calls.reads.load(Ordering::SeqCst), 0, "{case:?}");
	}
}

#[tokio::test]
async fn deleted_rebound_or_renonced_after_read_never_admits_the_captured_report() {
	for case in [
		Case::DeletedAfterRead,
		Case::ReboundAfterRead,
		Case::NonceAfterRead,
	] {
		let (value, calls) = fixture(case, |_| {}, false).await;
		assert!(value.is_err(), "{case:?}");
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(calls.reads.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn wrong_request_hash_or_host_is_refused_before_native_lookup() {
	for field in ["hash", "host", "arguments"] {
		let (value, calls) = fixture(
			Case::Complete,
			|p| match field {
				"hash" => p.original.request_sha256 = "b".repeat(64),
				"host" => p.original.host = "other".into(),
				_ => p.arguments["source"]["text"] = json!("different"),
			},
			false,
		)
		.await;
		assert!(value.is_err(), "{field}");
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 0);
		assert_eq!(calls.reads.load(Ordering::SeqCst), 0);
	}
}

#[tokio::test]
async fn malformed_bounds_and_nonpublic_tool_refuse_before_lookup() {
	for choice in 0..7 {
		let (value, calls) = fixture(
			Case::Complete,
			|p| match choice {
				0 => p.timeout_seconds = 0,
				1 => p.timeout_seconds = 31,
				2 => p.original.launch_nonce = "short".into(),
				3 => p.original.request_sha256 = "A".repeat(64),
				4 => p.original.job_id = "../substitute".into(),
				5 => p.tool = "process_start".into(),
				_ => {
					p.arguments.as_object_mut().unwrap().remove("request_key");
				}
			},
			false,
		)
		.await;
		assert!(value.is_err(), "{choice}");
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 0);
	}
}

#[test]
fn selected_release_profile_cannot_fall_through_to_ordinary_observation() {
	for selection in ["manifest", "sha"] {
		let mut cfg = config();
		let params = input(&cfg);
		let profile = cfg.hia_worker.as_mut().unwrap();
		if selection == "manifest" {
			profile.worker_release_manifest = Some("/srv/selected.json".into());
		} else {
			profile.worker_release_sha256 = Some("e".repeat(64));
		}
		assert!(prepare(&cfg, &params, Path::new("/controller"))
			.unwrap_err()
			.to_string()
			.contains("ordinary"));
	}
}

#[tokio::test]
async fn original_report_schema_and_request_binding_remain_mandatory() {
	for case in [
		Case::ReportHash,
		Case::ReportExtra,
		Case::ReportIncomplete,
		Case::DomainInvalid,
	] {
		let (value, calls) = fixture(case, |_| {}, false).await;
		assert!(value.is_err(), "{case:?}");
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(calls.reads.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn failed_cancelled_and_timed_out_originals_never_become_success() {
	for case in [Case::Failed, Case::Cancelled, Case::TimedOut] {
		let (value, calls) = fixture(case, |_| {}, false).await;
		assert!(
			value.unwrap_err().to_string().contains("successful"),
			"{case:?}"
		);
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 2);
		assert_eq!(calls.reads.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn corrupt_page_is_refused_without_a_new_lookup_or_replay() {
	let (value, calls) = fixture(Case::PageInvalid, |_| {}, false).await;
	assert!(value.is_err());
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
	assert_eq!(calls.reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn already_cancelled_call_never_enters_native_lookup() {
	let (value, calls) = fixture(Case::Complete, |_| {}, true).await;
	assert!(value.unwrap_err().to_string().contains("cancelled"));
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 0);
	assert_eq!(calls.reads.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cancellation_drops_only_the_current_lookup_or_page() {
	for case in [Case::CancelLookup, Case::CancelPage] {
		let (value, calls) = fixture(case, |_| {}, false).await;
		assert!(
			value.unwrap_err().to_string().contains("cancelled"),
			"{case:?}"
		);
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
		assert_eq!(calls.pending_drops.load(Ordering::SeqCst), 1);
	}
}

#[tokio::test]
async fn original_read_deadline_is_not_reset_by_a_page_or_final_lookup() {
	for case in [Case::DeadlineLookup, Case::DeadlinePage] {
		let started = std::time::Instant::now();
		let (value, calls) = fixture(case, |_| {}, false).await;
		assert!(
			value.unwrap_err().to_string().contains("deadline"),
			"{case:?}"
		);
		assert!(started.elapsed() < Duration::from_secs(3));
		assert_eq!(calls.lookups.load(Ordering::SeqCst), 1);
		assert_eq!(calls.pending_drops.load(Ordering::SeqCst), 1);
	}
}

#[cfg(unix)]
async fn real_owner_child(root: &Path) -> Result<()> {
	use crate::mcp::runtime::config::init_runtime;
	let mut value = serde_json::to_value(config())?;
	value["state_dir"] = json!(root.join("state"));
	value["hosts"]["worker"]["ssh_target"] = json!("isolated-original-observer-peer");
	value["hosts"]["worker"]["execution_mode"] = json!("isolated");
	value["hosts"]["worker"]["remote_state_dir"] = json!("/tmp/original-observer-peer");
	value["hosts"]["worker"]["allowed_read_path_prefixes"] = json!([root]);
	value["hosts"]["worker"]["allowed_write_path_prefixes"] = json!([root]);
	value["hosts"]["worker"]["allowed_cwd_prefixes"] = json!([root]);
	value["hia_worker"]["python_executable"] = json!(root.join("python"));
	value["hia_worker"]["working_directory"] = json!(root.join("source"));
	value["hia_worker"]["state_root"] = json!(root.join("hia-state"));
	value["hia_worker"]["artifact_roots"] = json!([root.join("inputs")]);
	let cfg: RuntimeConfig = serde_json::from_value(value)?;
	let mut params = input(&cfg);
	params.timeout_seconds = 10;
	let prepared = prepare(&cfg, &params, root)?;
	tokio::fs::write(
		root.join("worker-report.json"),
		canonical(&report(&prepared))?,
	)
	.await?;
	init_runtime(cfg)?;
	let trace = root.join("ssh-trace.jsonl");
	let before_missing = job_records(root).await?;
	assert!(execute(params.clone(), root, CancellationToken::new())
		.await
		.is_err());
	assert_eq!(job_records(root).await?, before_missing);
	assert!(!tokio::fs::try_exists(&trace).await?);
	// The fixture creates one inert original through the actual durable owner.
	// Only its private peer, not a system worker or a business executable, runs.
	let started: Value = serde_json::from_str(
		&crate::native::execute_or_observe_with_entry(prepared.params.clone(), |_| Ok(())).await?,
	)?;
	let job = started["job"]["id"]
		.as_str()
		.context("fixture original job")?;
	params.original.job_id = job.to_string();
	let records_before = job_records(root).await?;
	assert_eq!(records_before.len(), before_missing.len() + 1);
	let observed = execute(params.clone(), root, CancellationToken::new()).await?;
	assert_eq!(observed["original"]["job_id"], job);
	assert_eq!(observed["status"], "completed");
	for field in ["job", "nonce", "hash"] {
		let mut changed = params.clone();
		match field {
			"job" => changed.original.job_id = "replacement-job".into(),
			"nonce" => changed.original.launch_nonce = "b".repeat(32),
			_ => changed.original.request_sha256 = "b".repeat(64),
		}
		assert!(
			execute(changed, root, CancellationToken::new())
				.await
				.is_err(),
			"{field}"
		);
		assert_eq!(job_records(root).await?, records_before, "{field}");
	}
	let events: Vec<Value> = tokio::fs::read_to_string(&trace)
		.await?
		.lines()
		.map(serde_json::from_str)
		.collect::<serde_json::Result<_>>()?;
	assert_eq!(events.iter().filter(|e| e["kind"] == "launch").count(), 1);
	assert_eq!(events.iter().filter(|e| e["op"] == "read").count(), 1);
	let record_path = root.join("state/jobs").join(format!("{job}.json"));
	assert!(tokio::fs::try_exists(&record_path).await?);
	// Delete only this fixture's record. Even an in-process known-key cache
	// cannot turn a missing durable binding into a replacement publication.
	tokio::fs::remove_file(&record_path).await?;
	let deleted = job_records(root).await?;
	let trace_before = tokio::fs::read(&trace).await?;
	assert!(execute(params, root, CancellationToken::new())
		.await
		.is_err());
	assert_eq!(job_records(root).await?, deleted);
	assert_eq!(tokio::fs::read(&trace).await?, trace_before);
	Ok(())
}

#[cfg(unix)]
async fn job_records(root: &Path) -> Result<std::collections::BTreeMap<String, Vec<u8>>> {
	let path = root.join("state/jobs");
	let mut result = std::collections::BTreeMap::new();
	if !tokio::fs::try_exists(&path).await? {
		return Ok(result);
	}
	let mut items = tokio::fs::read_dir(path).await?;
	while let Some(item) = items.next_entry().await? {
		let name = item.file_name().to_string_lossy().into_owned();
		if name.ends_with(".json") {
			result.insert(name, tokio::fs::read(item.path()).await?);
		}
	}
	Ok(result)
}

#[cfg(unix)]
#[tokio::test]
async fn real_durable_owner_observer_never_starts_missing_deleted_or_rebound_jobs() {
	use std::os::unix::fs::PermissionsExt;
	const CHILD: &str = "HEPTA_TEST_ORIGINAL_OBSERVER_ROOT";
	if let Some(root) = std::env::var_os(CHILD) {
		real_owner_child(Path::new(&root)).await.unwrap();
		return;
	}
	let temp = tempfile::tempdir().unwrap();
	let root = tokio::fs::canonicalize(temp.path()).await.unwrap();
	for name in ["bin", "state", "authority", "source", "hia-state", "inputs"] {
		let path = root.join(name);
		tokio::fs::create_dir(&path).await.unwrap();
		tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
			.await
			.unwrap();
	}
	let fence = root.join("authority");
	for (name, bytes) in [
		(".owner.lock", Vec::new()),
		(
			".owner.json",
			serde_json::to_vec(&json!({
				"schema":"hepta-effect-owner-fence-v1","owner":"v4","epoch":1,
				"phase":"admitting","state_root":root.join("state"),"predecessor_state_root":null
			}))
			.unwrap(),
		),
	] {
		let path = fence.join(name);
		tokio::fs::write(&path, bytes).await.unwrap();
		tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
			.await
			.unwrap();
	}
	let ssh = root.join("bin/ssh");
	tokio::fs::write(&ssh, r#"#!/usr/bin/env python3
import json, os, pathlib, sys
request = json.load(sys.stdin)
root = pathlib.Path(os.environ['HEPTA_TEST_ORIGINAL_OBSERVER_ROOT'])
launch = 'executable' in request
event = {'kind': 'launch' if launch else 'observation', 'op': request.get('op'), 'job_id': request['job_id']}
with (root / 'ssh-trace.jsonl').open('a') as stream:
    stream.write(json.dumps(event) + '\n')
if launch:
    (root / 'launched-job').write_text(request['job_id'])
    print(json.dumps({'ok': True, 'backend': 'systemd_system', 'status': {'job_id': request['job_id']}}))
elif (root / 'launched-job').read_text() != request['job_id']:
    raise SystemExit('fixture refuses a different job')
elif request.get('op') == 'read':
    def page(name, data):
        offset = request.get(name + '_offset', 0)
        part = data[offset:offset + request['limit']]
        return {'offset': offset, 'next_offset': offset + len(part), 'size': len(data),
                'eof': offset + len(part) == len(data), 'bytes_hex': part.hex()}
    print(json.dumps({'job_id': request['job_id'],
        'stdout': page('stdout', (root / 'worker-report.json').read_bytes()), 'stderr': page('stderr', b'')}))
else:
    size = (root / 'worker-report.json').stat().st_size
    print(json.dumps({'job_id': request['job_id'], 'state': 'succeeded', 'status_authoritative': True,
        'terminal_publication_protocol': 1, 'terminal_publication_confirmed': True,
        'output_complete': True, 'output_durable': True, 'launch_nonce': 'a' * 32,
        'at_unix_ms': 123, 'exit_code': 0, 'timed_out': False, 'cancelled': False,
        'log_bytes': {'stdout': {'stored': size, 'seen': size}, 'stderr': {'stored': 0, 'seen': 0}},
        'log_truncated': {'stdout': False, 'stderr': False}, 'log_errors': {'stdout': None, 'stderr': None},
        'log_synced': {'stdout': True, 'stderr': True}}))
"#).await.unwrap();
	tokio::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700))
		.await
		.unwrap();
	let mut paths = vec![root.join("bin")];
	paths.extend(std::env::split_paths(
		&std::env::var_os("PATH").unwrap_or_default(),
	));
	let output = tokio::process::Command::new(std::env::current_exe().unwrap())
		.arg("--exact")
		.arg("mcp::hia_provider::original_observation::tests::real_durable_owner_observer_never_starts_missing_deleted_or_rebound_jobs")
		.arg("--nocapture")
		.env(CHILD, &root)
		.env("PATH", std::env::join_paths(paths).unwrap())
		.env("HEPTA_EFFECT_OWNER_FENCE_DIR", &fence)
		.env("HEPTA_EFFECT_OWNER_SELF", "v4")
		.env("HEPTA_EFFECT_OWNER_FENCE_REQUIRED", "1")
		.output().await.unwrap();
	assert!(
		output.status.success(),
		"isolated observer fixture failed:\n{}\n{}",
		String::from_utf8_lossy(&output.stdout),
		String::from_utf8_lossy(&output.stderr)
	);
}

#[tokio::test]
async fn synchronous_lookup_or_final_report_cannot_escape_the_original_deadline() {
	for case in [Case::SynchronousLookup, Case::SynchronousPage] {
		let (value, calls) = fixture(case, |_| {}, false).await;
		assert!(
			value.unwrap_err().to_string().contains("deadline"),
			"{case:?}"
		);
		assert!(calls.lookups.load(Ordering::SeqCst) <= 2);
	}
}
#[tokio::test]
async fn synchronous_page_cancellation_is_checked_before_result_publication() {
	let (value, calls) = fixture(Case::SynchronousCancelPage, |_| {}, false).await;
	assert!(value.unwrap_err().to_string().contains("cancelled"));
	assert_eq!(calls.reads.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn readonly_inputs_without_their_original_explicit_key_never_enter_lookup() {
	let (value, calls) = fixture(
		Case::Complete,
		|p| {
			p.tool = "hia_describe".into();
			p.arguments = json!({});
		},
		false,
	)
	.await;
	assert!(value
		.unwrap_err()
		.to_string()
		.contains("explicit original HIA request key"));
	assert_eq!(calls.lookups.load(Ordering::SeqCst), 0);
	assert_eq!(calls.reads.load(Ordering::SeqCst), 0);
}
