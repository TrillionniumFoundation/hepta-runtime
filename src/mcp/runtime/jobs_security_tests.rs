// Copyright 2026 Muvon Un Limited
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

use super::*;
use crate::mcp::runtime::test_support::physical_tempdir as tempdir;

fn request_digest(params: &ProcessStartParams) -> (u64, String) {
	let digest = super::request_digest(params).unwrap();
	(super::fingerprint(&digest), digest)
}
fn fingerprint(params: &ProcessStartParams) -> u64 {
	request_digest(params).0
}

fn write_private(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
	let path = path.as_ref();
	std::fs::write(path, contents)?;
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
	}
	Ok(())
}

#[cfg(unix)]
fn private_fixture(root: &Path, name: &str) -> PathBuf {
	use std::os::unix::fs::PermissionsExt;
	let state = root.join("private-state");
	let jobs = state.join("jobs");
	let job = jobs.join(name);
	std::fs::create_dir_all(&job).unwrap();
	for path in [&state, &jobs, &job] {
		std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
	}
	job
}

fn record(id: &str) -> JobRecord {
	JobRecord {
		execution_mode: ExecutionMode::Operator,
		system_jobctl: false,
		id: id.into(),
		host: "rog".into(),
		ssh_target: "rog".into(),
		unit: "hepta-test".into(),
		remote_job_dir: "/tmp/hepta-test".into(),
		executable: "/usr/bin/printf".into(),
		args: vec!["ok".into()],
		cwd: None,
		env_keys: vec![],
		created_unix_ms: 10,
		idempotency_key: Some("repeat-key".into()),
		request_fingerprint: 42,
		request_digest: Some("test-digest".into()),
		launch_state: "pending".into(),
		launch_error: None,
	}
}

#[test]
fn ids_are_valid_and_unique() {
	let a = next_job_id();
	let b = next_job_id();
	assert_ne!(a, b);
	assert!(valid_name(&a));
}

#[test]
fn fingerprint_binds_stdin_and_resource_limits() {
	let mut base = ProcessStartParams {
		host: "rog".into(),
		executable: "/usr/bin/printf".into(),
		args: vec!["ok".into()],
		cwd: Some("/tmp".into()),
		env: BTreeMap::new(),
		stdin: None,
		timeout_seconds: Some(10),
		idempotency_key: Some("key".into()),
		nice: Some(1),
		cpu_quota_percent: Some(20),
		memory_max_bytes: Some(134217728),
	};
	let original = fingerprint(&base);
	let (legacy, full) = request_digest(&base);
	assert_eq!(legacy, original);
	assert_eq!(full.len(), 64);
	assert!(full.bytes().all(|byte| byte.is_ascii_hexdigit()));
	base.stdin = Some("different".into());
	assert_ne!(original, fingerprint(&base));
	base.stdin = None;
	base.cpu_quota_percent = Some(21);
	assert_ne!(original, fingerprint(&base));
}

#[test]
fn same_idempotency_key_uses_same_start_lock() {
	assert!(Arc::ptr_eq(
		&start_lock("rog", Some("same")).unwrap(),
		&start_lock("rog", Some("same")).unwrap()
	));
}

#[test]
fn duplicate_durable_idempotency_owners_fail_closed() {
	let records = vec![record("job-1"), record("job-2")];
	let error = select_idempotent_record(records, "rog", "repeat-key").unwrap_err();
	assert!(error.to_string().contains("multiple durable owners"));

	let mut different_host = record("job-2");
	different_host.host = "mac".into();
	let records = vec![record("job-1"), different_host];
	let selected = select_idempotent_record(records, "rog", "repeat-key")
		.unwrap()
		.unwrap();
	assert_eq!(selected.id, "job-1");
}

#[test]
fn duplicate_owners_loaded_from_durable_store_refuse_reuse() {
	let dir = tempdir().unwrap();
	for id in ["job-1", "job-2"] {
		let entry = record(id);
		let path = dir.path().join(format!("{id}.json"));
		save_record_at(&path, &entry).unwrap();
	}
	let entries = scan_records_dir(dir.path()).unwrap();
	assert_eq!(entries.len(), 2);
	let error = select_idempotent_record(entries, "rog", "repeat-key").unwrap_err();
	assert!(error.to_string().contains("multiple durable owners"));
}

#[test]
fn stored_job_host_binding_rejects_alias_remapping() {
	let mut previous = record("job-1");
	previous.remote_job_dir = "/var/lib/hepta/jobs/job-1".into();

	// A restart with unchanged host identity and remote state root may inspect.
	assert!(verify_host_binding(&previous, "rog", "/var/lib/hepta").is_ok());
	assert!(verify_host_binding(&previous, "rog", "/var/lib/hepta/").is_ok());

	// Reusing the alias for another physical SSH target must never cancel or
	// query the new host using the old durable operation's credentials.
	let error = verify_host_binding(&previous, "different-target", "/var/lib/hepta").unwrap_err();
	assert!(error.to_string().contains("host binding changed"));

	// The remote root is part of the operation identity even with the same SSH
	// address: otherwise the same job ID can resolve to unrelated stored state.
	let error = verify_host_binding(&previous, "rog", "/var/lib/another").unwrap_err();
	assert!(error.to_string().contains("host binding changed"));

	previous.ssh_target = "different-target".into();
	assert!(verify_host_binding(&previous, "rog", "/var/lib/hepta").is_err());
}

#[test]
fn corrupt_record_blocks_idempotency_scan() {
	let dir = tempdir().unwrap();
	let valid = record("job-1");
	write_private(
		dir.path().join("job-1.json"),
		serde_json::to_vec(&valid).unwrap(),
	)
	.unwrap();
	write_private(dir.path().join("job-2.json"), b"{truncated").unwrap();
	let error = scan_records_dir(dir.path()).unwrap_err();
	assert!(error.to_string().contains("corrupt job record"));
}

#[test]
fn mismatched_filename_blocks_idempotency_scan() {
	let dir = tempdir().unwrap();
	let valid = record("job-1");
	write_private(
		dir.path().join("wrong.json"),
		serde_json::to_vec(&valid).unwrap(),
	)
	.unwrap();
	let error = scan_records_dir(dir.path()).unwrap_err();
	assert!(error.to_string().contains("filename/identity mismatch"));
}

#[test]
fn direct_lookup_rejects_different_durable_job_identity() {
	let dir = tempdir().unwrap();
	let path = dir.path().join("job-1.json");
	write_private(&path, serde_json::to_vec(&record("job-2")).unwrap()).unwrap();
	let error = read_record_at(&path, "job-1").unwrap_err();
	assert!(error.to_string().contains("filename/identity mismatch"));
}

#[test]
fn reused_read_buffer_keeps_short_receipt_separate_from_larger_predecessor() {
	let dir = tempdir().unwrap();
	let mut large = record("job-large");
	large.args = vec!["x".repeat(128 * 1024)];
	let mut small = record("job-small");
	small.args = vec!["short".into()];
	let large_path = dir.path().join("job-large.json");
	let small_path = dir.path().join("job-small.json");
	write_private(&large_path, serde_json::to_vec(&large).unwrap()).unwrap();
	write_private(&small_path, serde_json::to_vec(&small).unwrap()).unwrap();
	let mut bytes = b"not part of either receipt".to_vec();
	let first = read_record_at_with_buffer(&large_path, "job-large", &mut bytes).unwrap();
	assert!(bytes.is_empty());
	let second = read_record_at_with_buffer(&small_path, "job-small", &mut bytes).unwrap();
	assert_eq!(first.id, large.id);
	assert_eq!(
		first.args, large.args,
		"decoded records must own their data"
	);
	assert_eq!(second.id, small.id);
	assert_eq!(second.args, small.args);
	assert!(bytes.is_empty());
}

#[test]
fn reused_read_buffer_refuses_invalid_receipts_before_next_valid_read() {
	let dir = tempdir().unwrap();
	let good_path = dir.path().join("job-good.json");
	let bad_path = dir.path().join("job-bad.json");
	let good = record("job-good");
	write_private(&good_path, serde_json::to_vec(&good).unwrap()).unwrap();
	let mut bytes = Vec::new();
	let failures = [
		(b"{truncated".to_vec(), "corrupt job record"),
		(Vec::new(), "corrupt job record"),
		(
			serde_json::to_vec(&record("wrong-id")).unwrap(),
			"filename/identity mismatch",
		),
		(
			vec![b'x'; (MAX_JOB_RECORD_BYTES + 1) as usize],
			"oversized durable job record",
		),
	];
	for (raw, message) in failures {
		let prior = read_record_at_with_buffer(&good_path, "job-good", &mut bytes).unwrap();
		assert_eq!(prior.id, good.id);
		write_private(&bad_path, raw).unwrap();
		let error = read_record_at_with_buffer(&bad_path, "job-bad", &mut bytes).unwrap_err();
		assert!(error.to_string().contains(message), "{error}");
		assert!(
			bytes.is_empty(),
			"failed reads must not expose earlier bytes"
		);
		let next = read_record_at_with_buffer(&good_path, "job-good", &mut bytes).unwrap();
		assert_eq!(next.id, good.id);
		assert_eq!(next.args, good.args);
	}
}

#[test]
fn reused_read_buffer_retains_at_most_one_receipt_byte_budget() {
	let dir = tempdir().unwrap();
	let path = dir.path().join("job-limit.json");
	let mut largest = record("job-limit");
	largest.args = vec![String::new()];
	let overhead = serde_json::to_vec(&largest).unwrap().len();
	largest.args[0] = "x".repeat(MAX_JOB_RECORD_BYTES as usize - overhead);
	let raw = serde_json::to_vec(&largest).unwrap();
	assert_eq!(raw.len() as u64, MAX_JOB_RECORD_BYTES);
	write_private(&path, &raw).unwrap();
	let mut bytes = Vec::new();
	let decoded = read_record_at_with_buffer(&path, "job-limit", &mut bytes).unwrap();
	assert_eq!(
		decoded.args, largest.args,
		"the legal limit must remain readable"
	);
	assert!(bytes.is_empty());
	assert!(bytes.capacity() <= (MAX_JOB_RECORD_BYTES + 1) as usize);
	for index in 0..16 {
		let id = format!("job-small-{index}");
		let path = dir.path().join(format!("{id}.json"));
		write_private(&path, serde_json::to_vec(&record(&id)).unwrap()).unwrap();
		assert_eq!(
			read_record_at_with_buffer(&path, &id, &mut bytes)
				.unwrap()
				.id,
			id
		);
		assert!(bytes.capacity() <= (MAX_JOB_RECORD_BYTES + 1) as usize);
	}
	// A prior growth/error can leave a generic read buffer overallocated. Even
	// the next early metadata failure must release that excess retained memory.
	bytes = Vec::with_capacity((MAX_JOB_RECORD_BYTES * 2) as usize);
	bytes.extend_from_slice(b"stale");
	assert!(
		read_record_at_with_buffer(&dir.path().join("missing.json"), "missing", &mut bytes)
			.is_err()
	);
	assert!(bytes.is_empty());
	assert!(bytes.capacity() <= (MAX_JOB_RECORD_BYTES + 1) as usize);
}

#[cfg(unix)]
#[test]
fn direct_and_scan_lookup_reject_symlinked_job_receipts() {
	let records = tempdir().unwrap();
	let external = tempdir().unwrap();
	let target = external.path().join("job-1.json");
	let link = records.path().join("job-1.json");
	write_private(&target, serde_json::to_vec(&record("job-1")).unwrap()).unwrap();
	std::os::unix::fs::symlink(target, &link).unwrap();
	let error = read_record_at(&link, "job-1").unwrap_err();
	assert!(error.to_string().contains("unsafe durable job record type"));
	let error = scan_records_dir(records.path()).unwrap_err();
	assert!(error.to_string().contains("unsafe durable job record type"));
}

#[test]
fn atomic_record_replacement_preserves_valid_identity() {
	let dir = tempdir().unwrap();
	let path = dir.path().join("job-1.json");
	let mut entry = record("job-1");
	save_record_at(&path, &entry).unwrap();
	entry.launch_state = "launched".into();
	save_record_at(&path, &entry).unwrap();
	let records = scan_records_dir(dir.path()).unwrap();
	assert_eq!(records.len(), 1);
	assert_eq!(records[0].launch_state, "launched");
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		assert_eq!(
			std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
			0o600
		);
	}
}

#[cfg(unix)]
fn try_remote_resume(
	request_state: Option<&str>,
	extra: Option<(&str, &str)>,
) -> std::process::Output {
	use std::io::Write;
	use std::process::{Command, Stdio};
	let dir = tempdir().unwrap();
	let job_dir = private_fixture(dir.path(), "job-1");
	if let Some(request_state) = request_state {
		let request_state = match serde_json::from_str::<Value>(request_state) {
			Ok(mut value) => {
				value["job_dir"] = json!(job_dir);
				value["unit"] = json!("hepta-runtime-job-1");
				value.to_string()
			}
			Err(_) => request_state.to_owned(),
		};
		write_private(job_dir.join("request.json"), request_state).unwrap();
	}
	if let Some((filename, content)) = extra {
		write_private(job_dir.join(filename), content).unwrap();
	}
	let input = json!({
		"job_id": "job-1",
		"job_dir": job_dir,
		"request_fingerprint": "aabb",
		"unit": "hepta-runtime-job-1",
		"request_digest": "fullhash"
	})
	.to_string();
	let mut child = Command::new("python3")
		.arg("-c")
		.arg(private_remote_code(START_CODE).unwrap())
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child
		.stdin
		.take()
		.unwrap()
		.write_all(input.as_bytes())
		.unwrap();
	child.wait_with_output().unwrap()
}

#[cfg(unix)]
#[test]
fn corrupt_remote_request_refuses_replay() {
	let output = try_remote_resume(Some("{partial"), None);
	assert!(!output.status.success());
	assert!(
		String::from_utf8_lossy(&output.stderr).contains("corrupt remote job file request.json")
	);
}

#[cfg(unix)]
#[test]
fn acknowledged_request_without_launch_evidence_refuses_replay() {
	let request = r#"{"job_id":"job-1","request_fingerprint":"aabb","request_digest":"fullhash"}"#;
	let output = try_remote_resume(Some(request), None);
	assert!(!output.status.success());
	assert!(String::from_utf8_lossy(&output.stderr).contains("ambiguous prior launch"));
}

#[cfg(unix)]
#[test]
fn failed_remote_launch_is_not_reported_as_successful_reuse() {
	let request = r#"{"job_id":"job-1","request_fingerprint":"aabb","request_digest":"fullhash"}"#;
	let output = try_remote_resume(
		Some(request),
		Some(("launch.json", r#"{"backend":"launch_failed"}"#)),
	);
	assert!(!output.status.success());
	assert!(String::from_utf8_lossy(&output.stderr).contains("prior remote launch failed"));
}

#[cfg(unix)]
#[test]
fn confirmed_remote_launch_can_be_reconciled_without_restarting() {
	let request = r#"{"job_id":"job-1","request_fingerprint":"aabb","request_digest":"fullhash"}"#;
	let output = try_remote_resume(
		Some(request),
		Some(("launch.json", r#"{"backend":"systemd","unit":"u"}"#)),
	);
	assert!(output.status.success());
	assert!(String::from_utf8_lossy(&output.stdout).contains("reused_remote"));
}

#[cfg(unix)]
#[test]
fn orphaned_remote_effect_state_refuses_new_launch() {
	let output = try_remote_resume(None, Some(("started.json", r#"{"supervisor_pid":123}"#)));
	assert!(!output.status.success());
	assert!(String::from_utf8_lossy(&output.stderr).contains("prior or uncertain job artifacts"));
}

#[test]
fn tool_schema_advertises_required_idempotency_key() {
	let schema = serde_json::to_value(rmcp::schemars::schema_for!(ProcessStartParams)).unwrap();
	let required = schema["required"].as_array().unwrap();
	assert!(required.contains(&json!("idempotency_key")));
}

#[test]
fn starts_without_stable_idempotency_are_denied_before_external_effects() {
	let mut params = ProcessStartParams {
		host: "rog".into(),
		executable: "/usr/bin/printf".into(),
		args: vec!["ok".into()],
		cwd: None,
		env: BTreeMap::new(),
		stdin: None,
		timeout_seconds: None,
		idempotency_key: None,
		nice: None,
		cpu_quota_percent: None,
		memory_max_bytes: None,
	};
	for key in [
		None,
		Some(String::new()),
		Some("   ".into()),
		Some("x".repeat(257)),
	] {
		params.idempotency_key = key;
		let error = validate_start(&params).unwrap_err();
		assert!(error.to_string().contains("idempotency_key"), "{error}");
	}
}

#[test]
fn full_request_binding_changes_with_resource_limits() {
	let mut base = ProcessStartParams {
		host: "rog".into(),
		executable: "/usr/bin/printf".into(),
		args: vec!["ok".into()],
		cwd: None,
		env: BTreeMap::new(),
		stdin: Some("first".into()),
		timeout_seconds: None,
		idempotency_key: Some("key".into()),
		nice: None,
		cpu_quota_percent: None,
		memory_max_bytes: None,
	};
	let before = request_digest(&base).1;
	base.stdin = Some("second".into());
	assert_ne!(before, request_digest(&base).1);
}

#[test]
fn ambiguous_controller_launch_state_can_never_dispatch_a_reused_effect() {
	let mut entry = record("job-1");
	for state in ["pending", "launch_failed"] {
		entry.launch_state = state.into();
		let error = admit_observation_only_reuse(&entry).unwrap_err();
		assert!(error.to_string().contains("indeterminate"));
	}
	entry.launch_state = "unexpected".into();
	assert!(admit_observation_only_reuse(&entry).is_err());
	entry.launch_state = "launched".into();
	admit_observation_only_reuse(&entry).unwrap();
}

#[test]
fn legacy_request_binding_is_readable_but_not_replay_authority() {
	let mut entry = record("job-1");
	entry.request_digest = None;
	let err = verify_reuse_binding(&entry, "repeat-key", 42, "test-digest").unwrap_err();
	assert!(err.to_string().contains("legacy idempotency record"));
}

#[test]
fn full_request_binding_rejects_changed_payload() {
	let entry = record("job-1");
	verify_reuse_binding(&entry, "repeat-key", 42, "test-digest").unwrap();
	assert!(verify_reuse_binding(&entry, "repeat-key", 42, "tampered").is_err());
	assert!(verify_reuse_binding(&entry, "repeat-key", 43, "test-digest").is_err());
}

#[test]
fn stale_temp_record_is_never_overwritten() {
	let dir = tempdir().unwrap();
	let path = dir.path().join("job-1.json");
	let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
	write_private(&tmp, b"uncommitted").unwrap();
	let error = save_record_at(&path, &record("job-1")).unwrap_err();
	assert!(error
		.downcast_ref::<std::io::Error>()
		.is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists));
	assert_eq!(std::fs::read(&tmp).unwrap(), b"uncommitted");
	assert!(!path.exists());
}

#[test]
fn oversized_job_record_is_not_persisted_or_dispatched() {
	let dir = tempdir().unwrap();
	let path = dir.path().join("job-1.json");
	let mut entry = record("job-1");
	entry.args = vec!["x".repeat(MAX_JOB_RECORD_BYTES as usize + 1)];
	let error = save_record_at(&path, &entry).unwrap_err();
	assert!(error.to_string().contains("durable job record exceeds"));
	assert!(!path.exists(), "oversized receipt must not become durable");
	assert!(
		!path
			.with_extension(format!("json.tmp.{}", std::process::id()))
			.exists(),
		"oversized receipt must not leave an ambiguous temporary owner"
	);
}

#[test]
fn oversized_job_record_is_rejected_without_deserialization() {
	let dir = tempdir().unwrap();
	let path = dir.path().join("job-1.json");
	write_private(&path, vec![b'a'; (MAX_JOB_RECORD_BYTES + 1) as usize]).unwrap();
	let error = read_record_at(&path, "job-1").unwrap_err();
	assert!(error.to_string().contains("oversized durable job record"));
}

#[cfg(unix)]
#[test]
fn audit_append_denies_symlink_without_touching_target() {
	let dir = tempdir().unwrap();
	let target = dir.path().join("outside");
	let link = dir.path().join("events.jsonl");
	write_private(&target, b"untouched").unwrap();
	std::os::unix::fs::symlink(&target, &link).unwrap();
	assert!(open_audit_append(&link).is_err());
	assert_eq!(std::fs::read(target).unwrap(), b"untouched");
}

#[cfg(unix)]
#[test]
fn audit_append_creates_private_regular_file() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempdir().unwrap();
	let path = dir.path().join("events.jsonl");
	let mut file = open_audit_append(&path).unwrap();
	file.write_all(b"first\n").unwrap();
	file.sync_data().unwrap();
	assert_eq!(
		std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
		0o600
	);
	assert_eq!(std::fs::read(&path).unwrap(), b"first\n");
}

#[cfg(unix)]
#[test]
fn audit_append_migrates_legacy_public_mode_without_changing_content() {
	use std::os::unix::fs::PermissionsExt;
	let dir = tempdir().unwrap();
	let path = dir.path().join("events.jsonl");
	write_private(&path, b"original").unwrap();
	std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
	let mut file = open_audit_append(&path).unwrap();
	file.write_all(b"\n").unwrap();
	file.sync_data().unwrap();
	assert_eq!(
		std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
		0o600
	);
	assert_eq!(std::fs::read(path).unwrap(), b"original\n");
}

#[cfg(unix)]
#[test]
fn audit_append_denies_hardlinks_to_unrelated_files() {
	let dir = tempdir().unwrap();
	let target = dir.path().join("sensitive");
	let link = dir.path().join("events.jsonl");
	write_private(&target, b"unchanged").unwrap();
	std::fs::hard_link(&target, &link).unwrap();
	let error = open_audit_append(&link).err().unwrap();
	assert!(error.to_string().contains("hard-linked"));
	assert_eq!(std::fs::read(target).unwrap(), b"unchanged");
}

#[cfg(unix)]
fn remote_observer_binding_probe(
	code: &str,
	stored_digest: &str,
	claimed_digest: Option<&str>,
	stored_unit: &str,
) -> (std::process::Output, bool) {
	use std::io::Write;
	use std::process::{Command, Stdio};

	let dir = tempdir().unwrap();
	let job_dir = private_fixture(dir.path(), "job-1");
	use std::os::unix::fs::PermissionsExt;
	std::fs::set_permissions(&job_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
	write_private(
		job_dir.join("request.json"),
		json!({
			"job_id": "job-1",
			"job_dir": job_dir,
			"unit": stored_unit,
			"request_digest": stored_digest,
		})
		.to_string(),
	)
	.unwrap();
	write_private(job_dir.join("exit.json"), r#"{"exit_code":0}"#).unwrap();
	write_private(job_dir.join("stdout.log"), "verified").unwrap();
	let query = json!({
		"job_id": "job-1",
		"job_dir": job_dir,
		"unit": "hepta-runtime-job-1",
		"request_digest": claimed_digest,
	});
	let mut child = Command::new("python3")
		.arg("-c")
		.arg(bound_remote_code(code).unwrap())
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child
		.stdin
		.take()
		.unwrap()
		.write_all(query.to_string().as_bytes())
		.unwrap();
	let output = child.wait_with_output().unwrap();
	(output, job_dir.join("cancel-request.json").exists())
}

#[cfg(unix)]
#[test]
fn remote_status_read_and_cancel_reject_wrong_or_missing_effect_binding() {
	let accepted = "a".repeat(64);
	let wrong = "b".repeat(64);
	for code in [STATUS_CODE, READ_CODE, CANCEL_CODE] {
		for claimed in [None, Some(wrong.as_str())] {
			let (output, cancelled) =
				remote_observer_binding_probe(code, &accepted, claimed, "hepta-runtime-job-1");
			assert!(!output.status.success());
			assert!(!cancelled);
			assert!(String::from_utf8_lossy(&output.stderr)
				.contains("remote job request binding missing or mismatched"));
		}
		let (output, cancelled) =
			remote_observer_binding_probe(code, &accepted, Some(accepted.as_str()), "wrong-unit");
		assert!(!output.status.success());
		assert!(!cancelled);
	}
}

#[cfg(unix)]
#[test]
fn remote_status_and_read_accept_only_exact_bound_observations() {
	let digest = "a".repeat(64);
	let (status, _) = remote_observer_binding_probe(
		STATUS_CODE,
		&digest,
		Some(digest.as_str()),
		"hepta-runtime-job-1",
	);
	assert!(
		status.status.success(),
		"{}",
		String::from_utf8_lossy(&status.stderr)
	);
	let value: Value = serde_json::from_slice(&status.stdout).unwrap();
	assert_eq!(value["state"], "succeeded");
	let (read, _) = remote_observer_binding_probe(
		READ_CODE,
		&digest,
		Some(digest.as_str()),
		"hepta-runtime-job-1",
	);
	assert!(
		read.status.success(),
		"{}",
		String::from_utf8_lossy(&read.stderr)
	);
	let value: Value = serde_json::from_slice(&read.stdout).unwrap();
	assert_eq!(value["stdout"]["text"], "verified");
}

#[cfg(unix)]
fn bound_remote_read_probe(job_dir: &std::path::Path) -> std::process::Output {
	use std::io::Write;
	use std::process::{Command, Stdio};

	let query = json!({
		"job_id": "job-bound-read",
		"job_dir": job_dir,
		"unit": "hepta-runtime-job-bound-read",
		"request_digest": "a".repeat(64),
		"stdout_offset": 2,
		"limit": 4,
	});
	let mut child = Command::new("python3")
		.arg("-c")
		.arg(bound_remote_code(READ_CODE).unwrap())
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child
		.stdin
		.take()
		.unwrap()
		.write_all(query.to_string().as_bytes())
		.unwrap();
	child.wait_with_output().unwrap()
}

#[cfg(unix)]
#[test]
fn remote_read_denies_symlink_hardlink_and_foreign_request_file() {
	use std::os::unix::fs::symlink;

	let dir = tempdir().unwrap();
	let root = std::fs::canonicalize(dir.path()).unwrap();
	let job = private_fixture(&root, "job");
	let request = json!({
		"job_id": "job-bound-read",
		"job_dir": job,
		"unit": "hepta-runtime-job-bound-read",
		"request_digest": "a".repeat(64),
	});
	write_private(job.join("request.json"), request.to_string()).unwrap();
	let stdout = job.join("stdout.log");
	write_private(&stdout, b"0123456789").unwrap();

	let positive = bound_remote_read_probe(&job);
	assert!(
		positive.status.success(),
		"{}",
		String::from_utf8_lossy(&positive.stderr)
	);
	let payload: Value = serde_json::from_slice(&positive.stdout).unwrap();
	assert_eq!(payload["stdout"]["text"], "2345");
	assert_eq!(payload["stdout"]["next_offset"], 6);
	assert_eq!(payload["stderr"]["text"], "");

	let secret = root.join("outside-secret");
	write_private(&secret, b"DO-NOT-READ-OUTSIDE-LOG").unwrap();
	std::fs::remove_file(&stdout).unwrap();
	symlink(&secret, &stdout).unwrap();
	let blocked = bound_remote_read_probe(&job);
	assert!(!blocked.status.success());
	assert!(String::from_utf8_lossy(&blocked.stderr).contains("unsafe remote job file stdout.log"));
	assert!(!String::from_utf8_lossy(&blocked.stdout).contains("DO-NOT-READ"));

	std::fs::remove_file(&stdout).unwrap();
	std::fs::hard_link(&secret, &stdout).unwrap();
	let blocked = bound_remote_read_probe(&job);
	assert!(!blocked.status.success());
	assert!(String::from_utf8_lossy(&blocked.stderr).contains("non-regular or linked inode"));
	std::fs::remove_file(&stdout).unwrap();

	let alias = job.with_file_name("job-alias");
	symlink(&job, &alias).unwrap();
	let blocked = bound_remote_read_probe(&alias);
	assert!(!blocked.status.success());
	assert!(String::from_utf8_lossy(&blocked.stderr).contains("Not a directory"));

	std::fs::remove_file(job.join("request.json")).unwrap();
	symlink(&secret, job.join("request.json")).unwrap();
	let blocked = bound_remote_read_probe(&job);
	assert!(!blocked.status.success());
	assert!(
		String::from_utf8_lossy(&blocked.stderr).contains("unsafe remote job file request.json")
	);
	assert_eq!(std::fs::read(&secret).unwrap(), b"DO-NOT-READ-OUTSIDE-LOG");
}

#[cfg(unix)]
fn bound_remote_control_probe(code: &str, job: &std::path::Path) -> std::process::Output {
	use std::io::Write;
	use std::process::{Command, Stdio};

	let query = json!({
		"job_id": "job-control",
		"job_dir": job,
		"unit": "hepta-runtime-job-job-control",
		"request_digest": "a".repeat(64),
	});
	let mut child = Command::new("python3")
		.arg("-c")
		.arg(bound_remote_code(code).unwrap())
		.stdin(Stdio::piped())
		.stdout(Stdio::piped())
		.stderr(Stdio::piped())
		.spawn()
		.unwrap();
	child
		.stdin
		.take()
		.unwrap()
		.write_all(query.to_string().as_bytes())
		.unwrap();
	child.wait_with_output().unwrap()
}

#[cfg(unix)]
fn bound_remote_control_fixture() -> (tempfile::TempDir, std::path::PathBuf, String) {
	use std::os::unix::fs::PermissionsExt;

	let temporary = tempdir().unwrap();
	let root = std::fs::canonicalize(temporary.path()).unwrap();
	let job = private_fixture(&root, "job-control");
	std::fs::set_permissions(&job, std::fs::Permissions::from_mode(0o700)).unwrap();
	let request = json!({
		"job_id": "job-control",
		"job_dir": job,
		"unit": "hepta-runtime-job-job-control",
		"request_digest": "a".repeat(64),
	})
	.to_string();
	write_private(job.join("request.json"), &request).unwrap();
	write_private(job.join("exit.json"), r#"{"exit_code":0}"#).unwrap();
	(temporary, job, request)
}

#[cfg(unix)]
#[test]
fn missing_original_remote_directory_is_unknown_without_creation_or_replay() {
	use std::os::unix::fs::PermissionsExt;
	for existing_components in 0..3 {
		let temporary = tempdir().unwrap();
		let root = std::fs::canonicalize(temporary.path()).unwrap();
		let state = root.join("private-state");
		let jobs = state.join("jobs");
		let job = jobs.join("job-control");
		for path in [&state, &jobs].into_iter().take(existing_components) {
			std::fs::create_dir(path).unwrap();
			std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
		}
		let status = bound_remote_control_probe(STATUS_CODE, &job);
		assert!(
			status.status.success(),
			"{}",
			String::from_utf8_lossy(&status.stderr)
		);
		assert!(status.stderr.is_empty());
		let value: Value = serde_json::from_slice(&status.stdout).unwrap();
		assert_eq!(value, unavailable_status("job-control"));
		assert_eq!(state.exists(), existing_components > 0);
		assert_eq!(jobs.exists(), existing_components > 1);
		assert!(!job.exists());
		for code in [READ_CODE, CANCEL_CODE] {
			let refused = bound_remote_control_probe(code, &job);
			assert!(!refused.status.success());
			assert!(refused.stdout.is_empty());
		}
		assert_eq!(state.exists(), existing_components > 0);
		assert_eq!(jobs.exists(), existing_components > 1);
		assert!(!job.exists());
	}
}

#[cfg(unix)]
#[test]
fn unavailable_remote_status_does_not_mask_unsafe_ancestors_or_missing_binding() {
	use std::os::unix::fs::{symlink, PermissionsExt};
	for kind in [
		"directory-mode",
		"regular-file",
		"symlink",
		"dangling-symlink",
	] {
		let temporary = tempdir().unwrap();
		let root = std::fs::canonicalize(temporary.path()).unwrap();
		let state = root.join("private-state");
		let jobs = state.join("jobs");
		let job = jobs.join("job-control");
		std::fs::create_dir(&state).unwrap();
		std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
		let outside = root.join("outside");
		match kind {
			"directory-mode" => {
				std::fs::create_dir(&jobs).unwrap();
				std::fs::set_permissions(&jobs, std::fs::Permissions::from_mode(0o775)).unwrap();
			}
			"regular-file" => write_private(&jobs, b"unchanged").unwrap(),
			"symlink" => {
				std::fs::create_dir(&outside).unwrap();
				symlink(&outside, &jobs).unwrap();
			}
			"dangling-symlink" => symlink(&outside, &jobs).unwrap(),
			_ => unreachable!(),
		}
		let original = std::fs::symlink_metadata(&jobs).unwrap();
		let refused = bound_remote_control_probe(STATUS_CODE, &job);
		assert!(!refused.status.success(), "{kind}");
		assert!(refused.stdout.is_empty(), "{kind}");
		assert_eq!(
			std::fs::symlink_metadata(&jobs)
				.unwrap()
				.permissions()
				.mode(),
			original.permissions().mode()
		);
		assert!(!job.exists());
	}
	let (_temporary, job, _request) = bound_remote_control_fixture();
	std::fs::remove_file(job.join("request.json")).unwrap();
	std::fs::remove_file(job.join("exit.json")).unwrap();
	// A missing request with no retirement lock must remain a refusal, even
	// though a missing original directory has a read-only unknown status.
	for code in [STATUS_CODE, READ_CODE, CANCEL_CODE] {
		let refused = bound_remote_control_probe(code, &job);
		assert!(!refused.status.success());
		assert!(refused.stdout.is_empty());
	}
	// Use the actual retirement query/namespace contract so observation can
	// prove that no fence exists before reaching the original binding check.
	write_private(job.join("launch.lock"), b"").unwrap();
	for code in [STATUS_CODE, READ_CODE, CANCEL_CODE] {
		let refused = bound_remote_control_probe(code, &job);
		assert!(!refused.status.success());
		assert!(refused.stdout.is_empty());
		let error = String::from_utf8_lossy(&refused.stderr);
		assert!(
			error.contains("remote job request binding missing or mismatched"),
			"{error}"
		);
	}
	assert!(!job.join("request.json").exists());
	assert!(!job.join("exit.json").exists());
	assert!(!job.join("launch.json").exists());
	assert_eq!(std::fs::read(job.join("launch.lock")).unwrap(), b"");
	assert_eq!(std::fs::read_dir(&job).unwrap().count(), 1);
}

#[cfg(unix)]
#[test]
fn remote_status_and_cancel_accept_only_regular_bound_completion() {
	let (_temporary, job, _request) = bound_remote_control_fixture();
	let status = bound_remote_control_probe(STATUS_CODE, &job);
	assert!(
		status.status.success(),
		"{}",
		String::from_utf8_lossy(&status.stderr)
	);
	let value: Value = serde_json::from_slice(&status.stdout).unwrap();
	assert_eq!(value["state"], "succeeded");

	let cancellation = bound_remote_control_probe(CANCEL_CODE, &job);
	assert!(
		cancellation.status.success(),
		"{}",
		String::from_utf8_lossy(&cancellation.stderr)
	);
	let value: Value = serde_json::from_slice(&cancellation.stdout).unwrap();
	assert_eq!(value["result"], "already_exited");
	assert!(!job.join("cancel-request.json").exists());
}

#[cfg(unix)]
#[test]
fn remote_status_and_cancel_deny_symlinked_and_hardlinked_state() {
	use std::os::unix::fs::symlink;

	let (_temporary, job, request) = bound_remote_control_fixture();
	let root = job.parent().unwrap();
	let outside = root.join("outside-request");
	write_private(&outside, &request).unwrap();
	let request_path = job.join("request.json");

	let assert_denied = |code: &str, expected: &str| {
		let output = bound_remote_control_probe(code, &job);
		assert!(!output.status.success(), "unexpected control success");
		assert!(
			String::from_utf8_lossy(&output.stderr).contains(expected),
			"{}",
			String::from_utf8_lossy(&output.stderr)
		);
		assert!(!job.join("cancel-request.json").exists());
	};

	std::fs::remove_file(&request_path).unwrap();
	symlink(&outside, &request_path).unwrap();
	for code in [STATUS_CODE, CANCEL_CODE] {
		assert_denied(code, "unsafe remote job file request.json");
	}
	std::fs::remove_file(&request_path).unwrap();
	std::fs::hard_link(&outside, &request_path).unwrap();
	for code in [STATUS_CODE, CANCEL_CODE] {
		assert_denied(code, "linked inode");
	}
	std::fs::remove_file(&request_path).unwrap();
	write_private(&request_path, &request).unwrap();

	let exit_path = job.join("exit.json");
	let outside_exit = root.join("outside-exit");
	write_private(&outside_exit, r#"{"exit_code":0}"#).unwrap();
	std::fs::remove_file(&exit_path).unwrap();
	symlink(&outside_exit, &exit_path).unwrap();
	for code in [STATUS_CODE, CANCEL_CODE] {
		assert_denied(code, "unsafe remote job file exit.json");
	}
	std::fs::remove_file(&exit_path).unwrap();
	std::fs::hard_link(&outside_exit, &exit_path).unwrap();
	for code in [STATUS_CODE, CANCEL_CODE] {
		assert_denied(code, "linked inode");
	}
	std::fs::remove_file(&exit_path).unwrap();
	write_private(&exit_path, b"{corrupt").unwrap();
	for code in [STATUS_CODE, CANCEL_CODE] {
		assert_denied(code, "corrupt remote job file exit.json");
	}
	std::fs::remove_file(&exit_path).unwrap();
	write_private(&exit_path, r#"{"exit_code":0}"#).unwrap();

	let alias = job.with_file_name("job-alias");
	symlink(&job, &alias).unwrap();
	for code in [STATUS_CODE, CANCEL_CODE] {
		let output = bound_remote_control_probe(code, &alias);
		assert!(!output.status.success());
		assert!(String::from_utf8_lossy(&output.stderr).contains("Not a directory"));
	}
	assert_eq!(std::fs::read(&outside).unwrap(), request.as_bytes());
	assert_eq!(std::fs::read(&outside_exit).unwrap(), br#"{"exit_code":0}"#);
}

#[cfg(unix)]
#[test]
fn remote_cancel_denies_unknown_launch_and_missing_supervisor_identity_without_receipt() {
	let (_temporary, job, _request) = bound_remote_control_fixture();
	std::fs::remove_file(job.join("exit.json")).unwrap();

	write_private(job.join("launch.json"), r#"{"backend":"other"}"#).unwrap();
	let invalid = bound_remote_control_probe(CANCEL_CODE, &job);
	assert!(!invalid.status.success());
	assert!(
		String::from_utf8_lossy(&invalid.stderr).contains("frozen supervisor binding unavailable")
	);
	assert!(!job.join("cancel-request.json").exists());

	write_private(
		job.join("launch.json"),
		r#"{"backend":"detached","launcher_pid":123}"#,
	)
	.unwrap();
	write_private(
		job.join("started.json"),
		r#"{"supervisor_pid":123,"supervisor_identity":null}"#,
	)
	.unwrap();
	let unowned = bound_remote_control_probe(CANCEL_CODE, &job);
	assert!(!unowned.status.success());
	assert!(
		String::from_utf8_lossy(&unowned.stderr).contains("frozen supervisor binding unavailable")
	);
	assert!(!job.join("cancel-request.json").exists());
}
