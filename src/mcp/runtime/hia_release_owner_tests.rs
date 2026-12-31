// Copyright 2026 Muvon Un Limited
// Copyright 2026 TrillionniumFoundation
// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::mcp::hia_provider::{mutation_owner_key, prepare_request};
use crate::mcp::hia_worker_release::tests::fixture;
use serde_json::json;

fn request(text: &str) -> Value {
	json!({"catalog_sha256":crate::mcp::hia_contract::catalog_sha256(),
        "request_key":"one-original","artifact_profile":{"id":"artifacts","sha256":"c".repeat(64)},
        "source":{"kind":"utf8","text":text}})
}

#[cfg(unix)]
fn admission(root: &Path, text: &str) -> (RuntimeConfig, Admission) {
	let (mut config, subject, raw) = fixture();
	config.state_dir = root.to_owned();
	config.hia_worker = Some(
		subject
			.selected_profile(config.hia_worker.as_ref().unwrap())
			.unwrap(),
	);
	let ledger = super::super::hia_release_ledger::tests::fixture_capture(
		&mut config,
		&subject,
		&sha256(raw.as_bytes()),
	);
	let arguments = request(text);
	let prepared = prepare_request(
		&config,
		"hia_artifact",
		arguments.clone(),
		Path::new("/controller"),
	)
	.unwrap();
	let key = prepared.params.idempotency_key.as_ref().unwrap();
	let lock = Arc::new(acquire_at(root, key, true).unwrap().unwrap());
	let capture = WorkerEntryCapture {
		subject_json: raw,
		subject_sha256: prepared.profile.worker_release_sha256.clone().unwrap(),
		profile_json: String::from_utf8(
			canonical(&serde_json::to_value(&prepared.profile).unwrap()).unwrap(),
		)
		.unwrap(),
	};
	let value = Admission {
		execution_protocol: None,
		verity_protocol: None,
		terminal: None,
		lock,
		prepared,
		capture,
		ledger,
		authority: Authority::capture(&config).unwrap(),
		tool: "hia_artifact".into(),
		transport_arguments: arguments,
	};
	(config, value)
}

#[cfg(unix)]
fn directory() -> tempfile::TempDir {
	use std::os::unix::fs::PermissionsExt;
	let directory = tempfile::tempdir().unwrap();
	std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
	directory
}

#[cfg(unix)]
#[test]
fn hia_release_original_owner_survives_new_selection_and_execution_revocation() {
	let root = directory();
	let (mut config, admission) = admission(root.path(), "original bytes");
	admission
		.persist_first_owner("original-native-job")
		.unwrap();
	let stored = admission.lock.read_inner().unwrap().unwrap();
	let before = serde_json::to_value(&stored.prepared).unwrap();
	// The new manifest and executable deliberately do not exist.
	let selected = config.hia_worker.as_mut().unwrap();
	selected.worker_release_manifest = Some("/srv/removed/next-release.json".into());
	selected.worker_release_sha256 = Some("9".repeat(64));
	selected.python_executable = "/srv/removed/next-entry".into();
	selected.backend_sha256 = "8".repeat(64);
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	stored
		.observe("hia_artifact", &request("original bytes"), &config)
		.unwrap();
	assert_eq!(serde_json::to_value(&stored.prepared).unwrap(), before);
	assert!(stored
		.observe("hia_artifact", &request("changed bytes"), &config)
		.is_err());
	assert!(stored
		.observe("hia_candidate", &request("original bytes"), &config)
		.is_err());
	assert_eq!(stored.job_id, "original-native-job");
}

#[cfg(unix)]
#[test]
fn hia_release_original_owner_cannot_move_host_or_state_namespaces() {
	let root = directory();
	let (config, admission) = admission(root.path(), "payload");
	let owner = admission.frozen("fixed-native-job").unwrap();
	for variant in 0..4 {
		let mut moved = config.clone();
		match variant {
			0 => moved.hia_worker.as_mut().unwrap().state_root = "/srv/new-state".into(),
			1 => moved.hosts.get_mut("worker").unwrap().ssh_target = "new-host".into(),
			2 => moved.hosts.get_mut("worker").unwrap().remote_state_dir = "/srv/new-jobs".into(),
			_ => moved.state_dir = "/new-controller-state".into(),
		}
		assert!(owner
			.observe("hia_artifact", &request("payload"), &moved)
			.is_err());
	}
}

#[cfg(unix)]
#[test]
fn hia_release_complete_request_binding_refuses_changed_stdin_profile_or_subject() {
	let root = directory();
	let (_, admission) = admission(root.path(), "payload");
	let original = admission.frozen("fixed-native-job").unwrap();
	original.validate().unwrap();
	let mut changed = original.clone();
	changed.prepared.params.stdin.as_mut().unwrap().push(' ');
	assert!(changed.validate().is_err());
	let mut changed = original.clone();
	changed.prepared.profile.backend_sha256 = "0".repeat(64);
	assert!(changed.validate().is_err());
	let mut changed = original.clone();
	changed.capture.subject_json.push(' ');
	assert!(changed.validate().is_err());
	let mut changed = original.clone();
	changed.lease_subject.authority_sha256 = "0".repeat(64);
	assert!(changed.validate().is_err());
	let mut changed = original;
	changed.transport_arguments["source"]["text"] = json!("different original body");
	assert!(changed.validate().is_err());
}

#[cfg(unix)]
#[test]
fn hia_release_partial_publication_is_a_permanent_no_launch_tombstone() {
	let root = directory();
	let (_, admission) = admission(root.path(), "payload");
	let name = format!(
		"{}.json",
		admission.prepared.params.idempotency_key.as_ref().unwrap()
	);
	let mut partial = open_at(
		&admission.lock.directory,
		&name,
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		0o600,
	)
	.unwrap();
	partial
		.write_all(br#"{"schema":"hepta.hia.worker-release-request-owner.v1""#)
		.unwrap();
	partial.sync_all().unwrap();
	drop(partial);
	assert!(admission.lock.read_inner().is_err());
	assert!(admission.persist_first_owner("replacement-job").is_err());
	assert!(!root.path().join("jobs").exists());
}

#[cfg(unix)]
#[test]
fn hia_release_persisted_binding_retains_reserved_job_when_native_record_is_absent() {
	let root = directory();
	let (config, admission) = admission(root.path(), "payload");
	admission
		.persist_first_owner("reserved-before-native-publication")
		.unwrap();
	assert!(!root.path().join("jobs").exists());
	let owner = admission.lock.read_inner().unwrap().unwrap();
	owner
		.observe("hia_artifact", &request("payload"), &config)
		.unwrap();
	assert_eq!(owner.job_id, "reserved-before-native-publication");
	assert!(admission
		.persist_first_owner("replacement-native-job")
		.is_err());
}

#[cfg(unix)]
#[test]
fn hia_release_none_preserves_mutation_key_and_never_creates_private_owner_storage() {
	let root = directory();
	let (mut config, _, _) = fixture();
	config.state_dir = root.path().to_owned();
	let original = prepare_request(
		&config,
		"hia_artifact",
		request("payload"),
		Path::new("/controller"),
	)
	.unwrap();
	config.hia_worker.as_mut().unwrap().worker_release_manifest = None;
	config.hia_worker.as_mut().unwrap().worker_release_sha256 = None;
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.worker_release_ledger_config = None;
	config
		.hia_worker
		.as_mut()
		.unwrap()
		.worker_release_ledger_sha256 = None;
	let absent = prepare_request(
		&config,
		"hia_artifact",
		request("payload"),
		Path::new("/controller"),
	)
	.unwrap();
	assert_eq!(
		original.params.idempotency_key,
		absent.params.idempotency_key
	);
	assert_ne!(original.params.stdin, absent.params.stdin);
	let key = mutation_owner_key("hia_artifact", &request("payload"))
		.unwrap()
		.unwrap();
	assert!(acquire_at(root.path(), &key, false).unwrap().is_none());
	assert!(!root.path().join(OWNER_DIRECTORY).exists());
	let serialized = serde_json::to_value(config.hia_worker.unwrap()).unwrap();
	assert!(serialized.get("worker_release_manifest").is_none());
	assert!(serialized.get("worker_release_sha256").is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn hia_release_two_first_generations_share_one_physical_owner_lock() {
	use std::sync::mpsc;
	use std::time::Duration;
	let root = directory();
	let (_, first) = admission(root.path(), "payload");
	let key = first.prepared.params.idempotency_key.clone().unwrap();
	let path = root.path().to_owned();
	let (started_send, started_receive) = mpsc::channel();
	let (result_send, result_receive) = mpsc::channel();
	let second = std::thread::spawn(move || {
		started_send.send(()).unwrap();
		let lock = acquire_at(&path, &key, true).unwrap().unwrap();
		let existing = lock.read_inner().unwrap().unwrap();
		result_send.send(existing.job_id).unwrap();
	});
	started_receive
		.recv_timeout(Duration::from_secs(5))
		.unwrap();
	assert!(result_receive
		.recv_timeout(Duration::from_millis(50))
		.is_err());
	first
		.persist_first_owner("only-original-generation")
		.unwrap();
	drop(first);
	assert_eq!(
		result_receive.recv_timeout(Duration::from_secs(5)).unwrap(),
		"only-original-generation"
	);
	second.join().unwrap();
}

#[cfg(unix)]
#[test]
fn hia_release_replaced_lock_is_not_an_original_owner_capability() {
	let root = directory();
	let (_, admission) = admission(root.path(), "payload");
	admission.persist_first_owner("fixed-native-job").unwrap();
	let file = format!(
		"{}.lock",
		admission.prepared.params.idempotency_key.as_ref().unwrap()
	);
	let directory = root.path().join(OWNER_DIRECTORY);
	std::fs::rename(directory.join(&file), directory.join("previous.lock")).unwrap();
	drop(
		open_at(
			&admission.lock.directory,
			&file,
			libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
			0o600,
		)
		.unwrap(),
	);
	assert!(admission.lock.read_inner().is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn hia_release_selected_worker_transport_captures_and_executes_exact_sealed_images() {
	use std::process::{Command, Stdio};
	let root = directory();
	let (_, admitted) = admission(root.path(), "original UTF-8: café / 中文 / \t");
	let original = admitted.prepared.params.stdin.clone().unwrap();
	let mut stdin_bindings = Vec::new();
	for input in [
		original.clone(),
		format!(" \n{original}\r\n "),
		" {\"escaped\":\"line\\n tab\\t slash/\",\"unicode\":\"中文 café\"}\n".into(),
	] {
		let mut params = admitted.prepared.params.clone();
		params.stdin = Some(input);
		stdin_bindings.push(json!({
			"request": {
				"args": params.args, "cpu_quota_percent": params.cpu_quota_percent,
				"cwd": params.cwd, "env": params.env, "executable": params.executable,
				"host": params.host, "memory_max_bytes": params.memory_max_bytes,
				"nice": params.nice, "stdin": params.stdin,
				"timeout_seconds": params.timeout_seconds,
			},
			"request_digest": super::super::jobs::request_digest(&params).unwrap(),
			"profile": admitted.prepared.profile,
			"selection": admitted.capture,
		}));
	}
	let mut child = Command::new("python3")
		.args(["-B", "-c", include_str!("hia_worker_entry_tests.py")])
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.expect("Linux selected Worker capture requires Python 3");
	child
		.stdin
		.take()
		.unwrap()
		.write_all(&serde_json::to_vec(&serde_json::json!({"capture": include_str!("hia_worker_entry.py"), "supervisor_rust": include_str!("jobs.rs"), "stdin_bindings": stdin_bindings})).unwrap())
		.unwrap();
	let output = child.wait_with_output().unwrap();
	assert!(
		output.status.success(),
		"capture controls failed:\n{}",
		String::from_utf8_lossy(&output.stderr)
	);
}

#[cfg(unix)]
#[test]
fn hia_release_terminal_binds_complete_owner_bytes_under_the_original_lock() {
	let root = directory();
	let (_, admission) = admission(root.path(), "terminal original");
	admission
		.persist_first_owner("terminal-original-job")
		.unwrap();
	let frozen = admission.frozen("terminal-original-job").unwrap();
	let path = root
		.path()
		.join(OWNER_DIRECTORY)
		.join(format!("{}.json", frozen.owner_key));
	let original = std::fs::read(&path).unwrap();
	assert_eq!(
		admission.lock.retained_sha256(&frozen).unwrap(),
		sha256(&original)
	);
	let mut wrong_job = frozen.clone();
	wrong_job.job_id = "different-job".into();
	assert!(admission.lock.retained_sha256(&wrong_job).is_err());
	let mut wrong_key = frozen.clone();
	wrong_key.owner_key = format!("hia-agent-{}", "f".repeat(64));
	assert!(admission.lock.retained_sha256(&wrong_key).is_err());
	// Equal JSON values still have distinct physical proof pins.
	let reformatted = serde_json::to_vec_pretty(&frozen).unwrap();
	assert_ne!(original, reformatted);
	std::fs::write(&path, &reformatted).unwrap();
	assert_eq!(
		admission.lock.retained_sha256(&frozen).unwrap(),
		sha256(&reformatted)
	);
	assert_ne!(sha256(&original), sha256(&reformatted));
}

// These fixtures restore a complete synthetic predecessor owner directly. The
// current publisher must reject them; no Worker, helper or terminal consumer runs.
#[cfg(all(unix, not(hia_c703_native_contract)))]
fn write_retained_fixture(lock: &OwnerLock, owner: &FrozenOwner) -> Vec<u8> {
	let raw = serde_json::to_vec(owner).unwrap();
	let mut file = open_at(
		&lock.directory,
		&format!("{}.json", owner.owner_key),
		libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
		0o600,
	)
	.unwrap();
	file.write_all(&raw).unwrap();
	file.sync_all().unwrap();
	lock.directory.sync_all().unwrap();
	raw
}

#[cfg(all(unix, not(hia_c703_native_contract)))]
#[test]
fn hia_retained_owner_reader_preserves_exact_predecessor_bytes_and_original_job() {
	assert_retained_owner_bytes_and_job(crate::mcp::hia_contract::RETAINED_EF881_SHA256);
}

#[cfg(all(unix, not(hia_c703_native_contract)))]
#[test]
fn legacy_61325_observation_cannot_be_promoted_to_a_release_owner() {
	let root = directory();
	let (_, current) = admission(root.path(), "payload");
	let (config, legacy) = crate::mcp::hia_provider::retained_tests::legacy_owner_rejection_fixture(
		root.path(),
		"payload",
	);
	assert_eq!(
		current.prepared.params.idempotency_key.as_deref(),
		Some(legacy.owner_key.as_str())
	);
	assert!(current.lock.publish(&legacy).is_err());
	let raw = write_retained_fixture(&current.lock, &legacy);
	assert!(current
		.lock
		.read_inner()
		.unwrap_err()
		.to_string()
		.contains("not a reviewed observation contract"));
	assert!(current.lock.retained_sha256(&legacy).is_err());
	assert!(legacy
		.observe_retained("hia_artifact", &legacy.transport_arguments, &config)
		.is_err());
	assert!(legacy
		.observe("hia_artifact", &legacy.transport_arguments, &config)
		.is_err());
	assert!(super::super::hia_release_ledger::request(&legacy).is_err());
	assert!(current
		.persist_first_owner("replacement-current-job")
		.is_err());
	assert!(!root.path().join("jobs").exists());
	assert_eq!(
		std::fs::read(
			root.path()
				.join(OWNER_DIRECTORY)
				.join(format!("{}.json", legacy.owner_key))
		)
		.unwrap(),
		raw
	);
}

#[cfg(all(unix, not(hia_c703_native_contract)))]
fn assert_retained_owner_bytes_and_job(catalog: &str) {
	let root = directory();
	let (_, current) = admission(root.path(), "payload");
	let (mut config, predecessor) = crate::mcp::hia_provider::retained_tests::fixture_with_catalog(
		root.path(),
		"payload",
		catalog,
	);
	assert_eq!(
		current.prepared.params.idempotency_key.as_deref(),
		Some(predecessor.owner_key.as_str())
	);
	assert!(current.lock.publish(&predecessor).is_err());
	let raw = write_retained_fixture(&current.lock, &predecessor);
	let observed = current.lock.read_inner().unwrap().unwrap();
	assert_eq!(observed.owner_key, predecessor.owner_key);
	assert_eq!(observed.job_id, predecessor.job_id);
	assert_eq!(
		serde_json::to_value(&observed.prepared).unwrap(),
		serde_json::to_value(&predecessor.prepared).unwrap()
	);
	assert_eq!(
		current.lock.retained_sha256(&observed).unwrap(),
		sha256(&raw)
	);

	let next = config.hia_worker.as_mut().unwrap();
	next.worker_release_manifest = Some("/removed/next-manifest".into());
	next.worker_release_sha256 = Some("9".repeat(64));
	next.python_executable = "/removed/next-entry".into();
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	config.hosts.get_mut("worker").unwrap().allow_write = false;
	assert!(!observed
		.observe_retained("hia_artifact", &predecessor.transport_arguments, &config,)
		.unwrap()
		.is_current());
	assert!(observed
		.observe("hia_artifact", &predecessor.transport_arguments, &config,)
		.is_err());
	assert!(current
		.persist_first_owner("replacement-current-job")
		.is_err());
	assert!(super::super::hia_release_ledger::request(&observed).is_err());
	assert!(super::super::hia_release_terminal::bindings(
		&observed,
		sha256(&raw),
		"/srv/jobs/original".into(),
		format!("hepta-runtime-job-{}", predecessor.job_id),
	)
	.is_err());
	assert!(!root.path().join("jobs").exists());
	assert_eq!(
		std::fs::read(
			root.path()
				.join(OWNER_DIRECTORY)
				.join(format!("{}.json", predecessor.owner_key))
		)
		.unwrap(),
		raw
	);
}

#[cfg(all(unix, not(hia_c703_native_contract)))]
#[test]
fn hia_retained_owner_reader_rejects_unknown_catalogue_and_changed_original_body() {
	let root = directory();
	let (_, current) = admission(root.path(), "payload");
	let (config, mut predecessor) =
		crate::mcp::hia_provider::retained_tests::fixture(root.path(), "payload");
	let original = write_retained_fixture(&current.lock, &predecessor);
	let observed = current.lock.read_inner().unwrap().unwrap();
	let mut changed_body = predecessor.transport_arguments.clone();
	changed_body["source"]["text"] = json!("changed body");
	assert!(observed
		.observe_retained("hia_artifact", &changed_body, &config)
		.unwrap_err()
		.to_string()
		.contains("different tool body"));
	predecessor.prepared.profile.catalog_sha256 = "f".repeat(64);
	let changed = serde_json::to_vec(&predecessor).unwrap();
	assert_ne!(changed, original);
	let path = root
		.path()
		.join(OWNER_DIRECTORY)
		.join(format!("{}.json", predecessor.owner_key));
	std::fs::write(&path, &changed).unwrap();
	assert!(current
		.lock
		.read_inner()
		.unwrap_err()
		.to_string()
		.contains("not a reviewed observation contract"));
	assert!(current
		.persist_first_owner("replacement-current-job")
		.is_err());
	assert!(!root.path().join("jobs").exists());
	assert_eq!(std::fs::read(path).unwrap(), changed);
}

#[cfg(all(target_os = "linux", not(hia_c703_native_contract)))]
#[test]
fn hia_retained_old_and_current_observers_share_the_original_physical_lock() {
	use std::sync::mpsc;
	use std::time::Duration;
	let root = directory();
	let (_, current) = admission(root.path(), "payload");
	let (_, predecessor) =
		crate::mcp::hia_provider::retained_tests::fixture(root.path(), "payload");
	write_retained_fixture(&current.lock, &predecessor);
	let key = predecessor.owner_key.clone();
	let original_job = predecessor.job_id.clone();
	let path = root.path().to_owned();
	let (ready_send, ready_receive) = mpsc::channel();
	let (result_send, result_receive) = mpsc::channel();
	let observer = std::thread::spawn(move || {
		ready_send.send(()).unwrap();
		let lock = acquire_at(&path, &key, false).unwrap().unwrap();
		let owner = lock.read_inner().unwrap().unwrap();
		assert!(!owner.validate_retained().unwrap().is_current());
		result_send.send((owner.owner_key, owner.job_id)).unwrap();
	});
	ready_receive.recv_timeout(Duration::from_secs(5)).unwrap();
	assert!(result_receive
		.recv_timeout(Duration::from_millis(50))
		.is_err());
	assert!(current
		.persist_first_owner("replacement-current-job")
		.is_err());
	drop(current);
	assert_eq!(
		result_receive.recv_timeout(Duration::from_secs(5)).unwrap(),
		(predecessor.owner_key, original_job)
	);
	observer.join().unwrap();
	assert!(!root.path().join("jobs").exists());
}

#[cfg(unix)]
#[path = "hia_release_owner_pin_tests.rs"]
mod pin_tests;

#[cfg(unix)]
#[test]
fn hia_legacy_owner_absent_execution_protocol_preserves_original_wire_and_rejects_null() {
	let root = directory();
	let (_, admission) = admission(root.path(), "original legacy wire");
	let original = admission.frozen("sealed-original").unwrap();
	assert!(original.execution_protocol.is_none());
	let raw = serde_json::to_vec(&original).unwrap();
	assert!(!std::str::from_utf8(&raw)
		.unwrap()
		.contains("execution_protocol"));
	let restored: FrozenOwner = serde_json::from_slice(&raw).unwrap();
	assert_eq!(serde_json::to_vec(&restored).unwrap(), raw);
	restored.validate().unwrap();
	let mut explicit_null = serde_json::to_value(&original).unwrap();
	explicit_null["execution_protocol"] = Value::Null;
	assert!(serde_json::from_value::<FrozenOwner>(explicit_null).is_err());
}

#[cfg(unix)]
#[test]
fn hia_connected_owner_freezes_the_original_execution_selection_across_recovery() {
	let root = directory();
	let (mut config, mut admission) = admission(root.path(), "connected original");
	admission.execution_protocol = connected::first_admission(None).unwrap();
	assert!(admission.execution_protocol.is_some());
	let expected = admission.frozen("connected-original").unwrap();
	admission.persist_first_owner("connected-original").unwrap();
	let original = admission.lock.read_inner().unwrap().unwrap();
	assert_eq!(original.execution_protocol, expected.execution_protocol);
	let raw = serde_json::to_vec(&original).unwrap();
	assert!(std::str::from_utf8(&raw)
		.unwrap()
		.contains("execution_protocol"));
	let selected = config.hia_worker.as_mut().unwrap();
	selected.worker_release_manifest = Some("/removed/new-subject.json".into());
	selected.worker_release_sha256 = Some("9".repeat(64));
	selected.python_executable = "/removed/new-entry".into();
	config.hosts.get_mut("worker").unwrap().allow_execute = false;
	original
		.observe("hia_artifact", &request("connected original"), &config)
		.unwrap();
	assert_eq!(serde_json::to_vec(&original).unwrap(), raw);
	let mut downgraded = expected.clone();
	downgraded.execution_protocol = None;
	assert!(admission.lock.publish(&downgraded).is_err());
	assert_eq!(
		serde_json::to_vec(&admission.lock.read_inner().unwrap().unwrap()).unwrap(),
		raw
	);
}

#[cfg(unix)]
#[test]
fn hia_connected_owner_rejects_each_changed_compiled_binding_and_unknown_field() {
	let root = directory();
	let (_, mut admission) = admission(root.path(), "closed execution source");
	admission.execution_protocol = connected::first_admission(None).unwrap();
	let owner = admission.frozen("closed-connected").unwrap();
	let original = serde_json::to_value(&owner).unwrap();
	for name in [
		"schema",
		"source_sha256",
		"projected_start_sha256",
		"original_start_sha256",
		"reference_capture_sha256",
	] {
		let mut changed = original.clone();
		changed["execution_protocol"][name] = json!("f".repeat(64));
		let parsed: FrozenOwner = serde_json::from_value(changed).unwrap();
		assert!(parsed.validate().is_err(), "{name}");
		assert!(admission.lock.publish(&parsed).is_err(), "{name}");
	}
	for value in [json!(0), json!(1), json!(3)] {
		let mut changed = original.clone();
		changed["execution_protocol"]["protocol"] = value;
		assert!(serde_json::from_value::<FrozenOwner>(changed)
			.unwrap()
			.validate()
			.is_err());
	}
	for value in [Value::Null, json!(true), json!("2")] {
		let mut changed = original.clone();
		changed["execution_protocol"]["protocol"] = value;
		assert!(serde_json::from_value::<FrozenOwner>(changed).is_err());
	}
	let mut extra = original;
	extra["execution_protocol"]["fallback"] = json!("sealed-v1");
	assert!(serde_json::from_value::<FrozenOwner>(extra).is_err());
	assert!(admission.lock.read_inner().unwrap().is_none());
}
